/*
This file is part of the Notesnook project (https://notesnook.com/)

Copyright (C) 2023 Streetwriters (Private) Limited

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

/**
 * Clock protocol v5.1 REST client (spec §4, §5, §8.2, §9, §9a).
 *
 * Read surface: GET /version, GET /config, GET /rows, GET /rows/{id}.
 * Write surface (v2, §9): PUT /rows/{id} and the ver-conditioned
 * DELETE /rows/{id}?ver=N. This module is transport only — it maps §5
 * statuses to typed errors and shape-validates bodies; the rebase /
 * re-try semantics (silent rebase, stale_epoch, 429 pacing) live in
 * notes.ts writeRow/deleteRow, mirroring lib/sync.js.
 *
 * Reader obligations implemented here (§9a):
 *   R1 ver floor — planSync() skips manifest rows not newer than the cache,
 *      and pullRows() re-checks the envelope ver on arrival (stale envelope
 *      -> drop + re-fetch once; a server repeating this is reported in
 *      `inconsistent` and the cache is kept).
 *   R2 manifest is the live set — cached ids absent from GET /rows are
 *      surfaced as `deleted` on the next successful full sync.
 *   R3 epoch move — rows that fail to decrypt are reported as
 *      `undecryptable` and NEVER purged by guesswork; the caller keeps the
 *      last decryptable cache and retries next session.
 *   R4 unauthenticated clear fields — validateConfig() shape-checks
 *      /config (hex/b64 lengths, u32 ranges) before anything acts on it,
 *      and never accepts ep=0.
 */

import {
  base64ToBytes,
  ClockSyncError,
  decryptRow,
  type DecryptedRow,
  type RowEnvelope
} from "./crypto.js";

export interface ClockConfig {
  kdf: string;
  kdfParams: Record<string, unknown>;
  /** 16 bytes, lowercase hex (hex32). */
  salt: string;
  /** base64 of the 60B bootstrap wrap. */
  wrapped: string;
  ep: number;
  ver: number;
}

export interface RowManifestEntry {
  id: string;
  ver: number;
  ep: number;
}

/**
 * GET /rows outcome (§9): the valid entries plus a count of malformed
 * ones. One bad entry is NOT session-fatal — it is skipped and counted
 * (surfaced like the webui's "(+N bad)" and trudido's
 * TodoSyncReport.badManifestEntries); a manifest whose top-level `rows`
 * is not an array is a server-shape break and stays a hard error.
 */
export interface RowsManifest {
  rows: RowManifestEntry[];
  /** Manifest entries that failed typed validation and were skipped. */
  badManifestEntries: number;
}

/** §9 PUT /rows/{id} 200 body: the stored/current envelope, or the
 *  deleted maxver floor (row absent; the writer rebases onto maxver+1). */
export type PutRowOutcome =
  | { type: "envelope"; envelope: RowEnvelope }
  | { type: "deleted"; ver: number };

/**
 * §9 DELETE /rows/{id}?ver=N 200 body: {} (idempotent, already absent),
 * {deleted:true, ver} (absent, maxver floor kept) or the current ver
 * (rebase: the caller re-decides and re-deletes at that ver).
 */
export type DeleteRowOutcome =
  | { type: "absent" }
  | { type: "deleted"; ver: number }
  | { type: "rebase"; ver: number };

// ------------------------------------------------------------ §5 errors

/** Empty-body 404: the bearer gate dropped us (§4 silent drop, L3). */
export class UnauthenticatedError extends ClockSyncError {
  constructor() {
    super(
      "unauthenticated",
      "404 with empty body: unauthenticated, unknown or disabled (spec §4/§5)"
    );
    this.name = "UnauthenticatedError";
  }
}

/** Authenticated 404 {"error":"not_found"} (§5). */
export class NotFoundError extends ClockSyncError {
  constructor() {
    super("not_found", "resource not found (spec §5)");
    this.name = "NotFoundError";
  }
}

/** Authenticated 403, empty body: capability violation (§5). */
export class ForbiddenError extends ClockSyncError {
  constructor() {
    super("forbidden", "capability violation (spec §5)");
    this.name = "ForbiddenError";
  }
}

/** Authenticated 400 {"error":"<short string>"} (§5). */
export class BadRequestError extends ClockSyncError {
  constructor(error: string) {
    super("bad_request", error);
    this.name = "BadRequestError";
  }
}

/** 400 {"error":"stale_epoch"}: refetch /config, re-derive, retry (§5). */
export class StaleEpochError extends BadRequestError {
  constructor() {
    super("stale_epoch");
    this.name = "StaleEpochError";
  }
}

/** 429 {"error":"rate"}: backoff, never failure (§5/§16). */
export class RateLimitError extends ClockSyncError {
  readonly retryAfterSec: number;

  constructor(retryAfterSec: number) {
    super(
      "rate_limited",
      "rate limited (429): pace and retry, never fail (spec §5/§16)"
    );
    this.name = "RateLimitError";
    this.retryAfterSec = retryAfterSec;
  }
}

/** Transport failure (fetch rejected). */
export class NetworkError extends ClockSyncError {
  constructor(cause: unknown) {
    super("network", `network request failed: ${String(cause)}`);
    this.name = "NetworkError";
  }
}

/** Authenticated but malformed response body (§5/§9a R4). */
export class ProtocolError extends ClockSyncError {
  constructor(message: string) {
    super("protocol", message);
    this.name = "ProtocolError";
  }
}

function isU32(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xffffffff
  );
}

const ROW_ID_RE = /^[a-z0-9:-]{1,64}$/;

// -------------------------------------------------------------- client

export interface ClockClientOptions {
  /** Worker origin, e.g. "https://clock.example.com" (no trailing slash). */
  baseUrl: string;
  /** AUTH_UI bearer, 64 lowercase hex chars (§3/§4). */
  authUiHex: string;
  /** Injectable fetch (tests, React Native). Defaults to globalThis.fetch. */
  fetchImpl?: typeof fetch;
}

export class ClockClient {
  readonly baseUrl: string;
  readonly authUiHex: string;
  private readonly doFetch: typeof fetch;

  constructor(options: ClockClientOptions) {
    if (!/^[0-9a-f]{64}$/.test(options.authUiHex))
      throw new ClockSyncError(
        "auth_invalid",
        "authUiHex must be 64 lowercase hex characters"
      );
    if (
      typeof options.baseUrl !== "string" ||
      !/^https?:\/\//.test(options.baseUrl)
    )
      throw new ClockSyncError(
        "auth_invalid",
        "baseUrl must be an http(s) origin"
      );
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.authUiHex = options.authUiHex;
    this.doFetch = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
    if (typeof this.doFetch !== "function")
      throw new ClockSyncError(
        "no_fetch",
        "no fetch implementation available (pass fetchImpl)"
      );
  }

  private async request(
    path: string,
    signal?: AbortSignal,
    method: "GET" | "PUT" | "DELETE" = "GET",
    body?: string
  ): Promise<{ status: number; text: string; retryAfter: number | null }> {
    let response: Response;
    try {
      response = await this.doFetch(this.baseUrl + path, {
        method,
        headers: {
          Authorization: `Bearer ${this.authUiHex}`,
          Accept: "application/json",
          ...(body !== undefined
            ? { "Content-Type": "application/json" }
            : {})
        },
        ...(body !== undefined ? { body } : {}),
        signal
      });
    } catch (error) {
      if (error instanceof ClockSyncError) throw error;
      throw new NetworkError(error);
    }
    const text = await response.text().catch(() => "");
    const retryAfterHeader = response.headers?.get("Retry-After");
    const retryAfter =
      retryAfterHeader !== null && /^\d+$/.test(retryAfterHeader)
        ? parseInt(retryAfterHeader, 10)
        : null;
    return { status: response.status, text, retryAfter };
  }

  /** Shared §5 status -> typed-error mapping for JSON endpoints. */
  private parseResponse(
    path: string,
    status: number,
    text: string,
    retryAfter: number | null
  ): unknown {
    if (status === 404 && text === "") throw new UnauthenticatedError();
    let body: unknown = null;
    if (text !== "") {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    const errorField =
      body !== null &&
      typeof body === "object" &&
      typeof (body as Record<string, unknown>).error === "string"
        ? ((body as Record<string, unknown>).error as string)
        : "";
    if (status === 200) return body;
    if (status === 400) {
      if (errorField === "stale_epoch") throw new StaleEpochError();
      throw new BadRequestError(errorField || "bad request");
    }
    if (status === 403) throw new ForbiddenError();
    if (status === 404) {
      if (errorField === "not_found") throw new NotFoundError();
      throw new UnauthenticatedError();
    }
    if (status === 429) throw new RateLimitError(retryAfter ?? 1);
    throw new ClockSyncError(
      "http_" + status,
      `unexpected HTTP ${status} from ${path}`
    );
  }

  private async getJson(path: string, signal?: AbortSignal): Promise<unknown> {
    const { status, text, retryAfter } = await this.request(path, signal);
    return this.parseResponse(path, status, text, retryAfter);
  }

  private async sendJson(
    method: "PUT" | "DELETE",
    path: string,
    body: unknown,
    signal?: AbortSignal
  ): Promise<unknown> {
    const { status, text, retryAfter } = await this.request(
      path,
      signal,
      method,
      body === undefined ? undefined : JSON.stringify(body)
    );
    return this.parseResponse(path, status, text, retryAfter);
  }

  /** GET /version -> {"proto":"5.1"} (§17; additive minors are compatible). */
  async getVersion(signal?: AbortSignal): Promise<string> {
    const body = await this.getJson("/version", signal);
    if (
      body !== null &&
      typeof body === "object" &&
      typeof (body as Record<string, unknown>).proto === "string"
    )
      return (body as Record<string, unknown>).proto as string;
    throw new ProtocolError("GET /version: malformed response");
  }

  /** GET /config (§8.2). R4 shape-validated; fetch at every unlock/sync. */
  async getConfig(signal?: AbortSignal): Promise<ClockConfig> {
    return validateConfig(await this.getJson("/config", signal));
  }

  /**
   * GET /rows manifest (§9): clear metadata only, excludes the config
   * row. Entries are typed-validated per §9a R4; malformed entries are
   * skipped and counted (never session-fatal — one bad entry must not
   * kill the whole sync), while a non-array `rows` is a server-shape
   * break and throws.
   */
  async getRowsManifest(signal?: AbortSignal): Promise<RowsManifest> {
    const body = await this.getJson("/rows", signal);
    if (
      body === null ||
      typeof body !== "object" ||
      !Array.isArray((body as Record<string, unknown>).rows)
    )
      throw new ProtocolError("GET /rows: malformed manifest");
    const rows = (body as Record<string, unknown>).rows as unknown[];
    const entries: RowManifestEntry[] = [];
    let badManifestEntries = 0;
    for (const entry of rows) {
      const valid = tryManifestEntry(entry);
      if (valid === null) badManifestEntries++;
      else entries.push(valid);
    }
    return { rows: entries, badManifestEntries };
  }

  /** GET /rows/{id} (§9): the full envelope. */
  async getRow(id: string, signal?: AbortSignal): Promise<RowEnvelope> {
    if (typeof id !== "string" || !ROW_ID_RE.test(id))
      throw new ClockSyncError(
        "row_invalid",
        "row id must match the §6 charset [a-z0-9:-], 1..64 chars"
      );
    return validateEnvelope(await this.getJson(`/rows/${id}`, signal));
  }

  /**
   * PUT /rows/{id} (§9, AUTH_UI only). Body: {ver, ep, nonce, ct} — the
   * id rides the URL. Returns the server's arbitration outcome; the
   * caller (notes.ts writeRow) implements the rebase semantics.
   */
  async putRow(
    id: string,
    envelope: RowEnvelope,
    signal?: AbortSignal
  ): Promise<PutRowOutcome> {
    if (typeof id !== "string" || !ROW_ID_RE.test(id))
      throw new ClockSyncError(
        "row_invalid",
        "row id must match the §6 charset [a-z0-9:-], 1..64 chars"
      );
    const body = await this.sendJson(
      "PUT",
      `/rows/${id}`,
      {
        ver: envelope.ver,
        ep: envelope.ep,
        nonce: envelope.nonce,
        ct: envelope.ct
      },
      signal
    );
    return parsePutBody(id, body);
  }

  /**
   * DELETE /rows/{id}?ver=N (§9, AUTH_UI only). `ver` is the writer's
   * last-seen ver (REQUIRED); the server only deletes on a ver match.
   */
  async deleteRow(
    id: string,
    ver: number,
    signal?: AbortSignal
  ): Promise<DeleteRowOutcome> {
    if (typeof id !== "string" || !ROW_ID_RE.test(id))
      throw new ClockSyncError(
        "row_invalid",
        "row id must match the §6 charset [a-z0-9:-], 1..64 chars"
      );
    if (!isU32(ver) || ver < 1)
      throw new ClockSyncError(
        "row_invalid",
        "DELETE ver (writer's last-seen) must be a u32 >= 1"
      );
    const body = await this.sendJson(
      "DELETE",
      `/rows/${id}?ver=${ver}`,
      undefined,
      signal
    );
    return parseDeleteBody(id, body);
  }
}

// -------------------------------------------------------- shape checks

function requireObject(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new ProtocolError(`${what}: expected an object`);
  return value as Record<string, unknown>;
}

/** §9a R4: shape-validate /config's clear fields before acting on them. */
export function validateConfig(value: unknown): ClockConfig {
  const config = requireObject(value, "GET /config");
  if (
    typeof config.kdf !== "string" ||
    (config.kdf !== "argon2id" && config.kdf !== "pbkdf2")
  )
    throw new ProtocolError("GET /config: kdf must be argon2id or pbkdf2");
  const kdfParams = requireObject(config.kdf_params, "GET /config: kdf_params");
  if (typeof config.salt !== "string" || !/^[0-9a-f]{32}$/.test(config.salt))
    throw new ProtocolError(
      "GET /config: salt must be 16 bytes of lowercase hex (hex32)"
    );
  if (typeof config.wrapped !== "string")
    throw new ProtocolError("GET /config: wrapped must be a base64 string");
  try {
    if (base64ToBytes(config.wrapped).length !== 60)
      throw new Error("bad length");
  } catch {
    throw new ProtocolError(
      "GET /config: wrapped must be base64 of exactly 60 bytes"
    );
  }
  if (!isU32(config.ep) || config.ep < 1)
    throw new ProtocolError(
      "GET /config: ep must be a u32 >= 1 (spec §9a R4: ep=0 is never valid)"
    );
  if (!isU32(config.ver) || config.ver < 1)
    throw new ProtocolError("GET /config: ver must be a u32 >= 1");
  return {
    kdf: config.kdf,
    kdfParams: kdfParams,
    salt: config.salt,
    wrapped: config.wrapped,
    ep: config.ep,
    ver: config.ver
  };
}

/**
 * Typed per-entry validation (§9a R4) for manifest rows. Returns null
 * for a non-shape entry instead of throwing — getRowsManifest skips and
 * counts those (mirroring trudido's V5Manifest.skippedBad); only a
 * non-array top-level `rows` is a hard server-shape break.
 */
function tryManifestEntry(value: unknown): RowManifestEntry | null {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    return null;
  const entry = value as Record<string, unknown>;
  if (typeof entry.id !== "string" || !ROW_ID_RE.test(entry.id)) return null;
  if (!isU32(entry.ver) || entry.ver < 1) return null;
  if (!isU32(entry.ep) || entry.ep < 1) return null;
  return { id: entry.id, ver: entry.ver, ep: entry.ep };
}

function validateEnvelope(value: unknown): RowEnvelope {
  const envelope = requireObject(value, "GET /rows/{id} envelope");
  if (typeof envelope.id !== "string" || !ROW_ID_RE.test(envelope.id))
    throw new ProtocolError(
      "GET /rows/{id}: id must match the §6 charset [a-z0-9:-], 1..64 chars"
    );
  if (!isU32(envelope.ver) || envelope.ver < 1)
    throw new ProtocolError("GET /rows/{id}: ver must be a u32 >= 1");
  if (!isU32(envelope.ep) || envelope.ep < 1)
    throw new ProtocolError("GET /rows/{id}: ep must be a u32 >= 1");
  if (typeof envelope.nonce !== "string")
    throw new ProtocolError("GET /rows/{id}: nonce must be base64");
  if (typeof envelope.ct !== "string")
    throw new ProtocolError("GET /rows/{id}: ct must be base64");
  return {
    id: envelope.id,
    ver: envelope.ver,
    ep: envelope.ep,
    nonce: envelope.nonce,
    ct: envelope.ct
  };
}

/**
 * §9 PUT 200 body: {"id", "ver", "ep", "nonce", "ct"} (stored or
 * rebase-live envelope — the caller tells them apart by ver) or
 * {"id", "ver", "deleted":true} (absent, maxver floor). Anything else is
 * a bad_response (writeRow parity with lib/sync.js).
 */
function parsePutBody(id: string, body: unknown): PutRowOutcome {
  const object = requireObject(body, `PUT /rows/${id}`);
  if (object.deleted === true) {
    if (!isU32(object.ver) || object.ver < 1)
      throw new ClockSyncError(
        "bad_response",
        `PUT /rows/${id}: deleted body needs a u32 ver (§9)`
      );
    return { type: "deleted", ver: object.ver };
  }
  return { type: "envelope", envelope: validateEnvelope(object) };
}

/**
 * §9 DELETE 200 body (strict shape, S52 audit F2.1 parity with
 * lib/sync.js): {} -> idempotent absent; {deleted:true, ver} -> floor
 * kept; anything else with an integer ver -> rebase at that ver.
 */
function parseDeleteBody(id: string, body: unknown): DeleteRowOutcome {
  const object = requireObject(body, `DELETE /rows/${id}`);
  if (Object.keys(object).length === 0) return { type: "absent" };
  if (object.deleted === true) {
    if (!isU32(object.ver) || object.ver < 1)
      throw new ClockSyncError(
        "bad_response",
        `DELETE /rows/${id}: deleted body needs a u32 ver (§9)`
      );
    return { type: "deleted", ver: object.ver };
  }
  if (!isU32(object.ver) || object.ver < 1)
    throw new ClockSyncError(
      "bad_response",
      `DELETE /rows/${id}: unrecognized body (§9: {}, {deleted,ver} or a ver)`
    );
  return { type: "rebase", ver: object.ver };
}

// ------------------------------------------- §9a R1/R2 sync planning

export interface SyncPlan {
  /** Manifest rows strictly newer than the cache (R1 pre-check). */
  toFetch: RowManifestEntry[];
  /** Cached ids absent from the manifest: deleted (R2 live set). */
  deleted: string[];
}

/**
 * R1 (ver floor) + R2 (manifest is the live set) over a manifest and the
 * caller's cached vers. Rows not newer than the cache are not fetched.
 */
export function planSync(
  manifest: RowManifestEntry[],
  cachedVers: ReadonlyMap<string, number>
): SyncPlan {
  const live = new Set(manifest.map((entry) => entry.id));
  const deleted: string[] = [];
  for (const id of cachedVers.keys()) if (!live.has(id)) deleted.push(id);
  const toFetch = manifest.filter(
    (entry) => (cachedVers.get(entry.id) ?? 0) < entry.ver
  );
  return { toFetch, deleted };
}

export interface PullRowsOptions {
  cachedVers?: ReadonlyMap<string, number>;
  signal?: AbortSignal;
}

export interface PullRowsResult<T = unknown> {
  rows: DecryptedRow<T>[];
  deleted: string[];
  undecryptable: string[];
  inconsistent: string[];
  skipped: string[];
}

/**
 * Full reader pull over a manifest: fetches rows newer than the cache,
 * decrypts, and reports the §9a outcomes. Does not itself cache anything —
 * the caller owns the cache and merges `rows`, applies `deleted`, keeps
 * `undecryptable` (R3) and `inconsistent` (R1) as-is.
 */
export async function pullRows<T = unknown>(
  client: ClockClient,
  kData: Uint8Array,
  manifest: RowManifestEntry[],
  options: PullRowsOptions = {}
): Promise<PullRowsResult<T>> {
  const cachedVers = options.cachedVers ?? new Map<string, number>();
  const plan = planSync(manifest, cachedVers);
  const rows: DecryptedRow<T>[] = [];
  const undecryptable: string[] = [];
  const inconsistent: string[] = [];
  const skipped: string[] = [];
  for (const entry of plan.toFetch) {
    const cached = cachedVers.get(entry.id) ?? 0;
    let envelope = await client.getRow(entry.id, options.signal);
    if (envelope.ver <= cached) {
      // R1: the server served a stale envelope under a fresh manifest ver.
      // Drop it and re-fetch once; if it repeats, the server is
      // detectably inconsistent — keep the cache and report the id.
      envelope = await client.getRow(entry.id, options.signal);
      if (envelope.ver <= cached) {
        inconsistent.push(entry.id);
        continue;
      }
    }
    try {
      rows.push(await decryptRow<T>(kData, envelope));
    } catch (error) {
      if (
        error instanceof ClockSyncError &&
        (error.code === "gcm_auth_failed" || error.code === "row_invalid")
      ) {
        // R3: rows may fail to decrypt during a key-epoch move; they are
        // kept from cache, never purged by guesswork.
        undecryptable.push(entry.id);
        continue;
      }
      throw error;
    }
  }
  for (const entry of manifest)
    if (!plan.toFetch.some((fetch) => fetch.id === entry.id))
      skipped.push(entry.id);
  return { rows, deleted: plan.deleted, undecryptable, inconsistent, skipped };
}
