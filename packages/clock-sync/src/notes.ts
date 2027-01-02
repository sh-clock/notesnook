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
 * v1 read model for clock-sync: the "note:" row namespace.
 *
 * NAMESPACE (client convention, legal per protocol §17 additive evolution:
 * "new row types" are a minor bump and the server is type-blind — "ids
 * carry the namespace; the store is flat", §9 notes). This module defines:
 *
 *   id      "note:{uuid4}"  (lowercase uuid4; §6 charset [a-z0-9:-])
 *   payload { "title": string, "text": string,
 *             "edited_at": u32 Unix seconds, "pinned": boolean }
 *
 * Working set (client-enforced cap, mirroring the §13 todo cap): the 64
 * most recent rows by edited_at. Recency lives inside the ciphertext, so
 * all live note: rows are fetched and the cap is applied after decrypt;
 * rows beyond the cap stay on the server untouched (NOT deleted).
 *
 * v2 adds the §9 WRITE path (mirroring the cross-verified reference
 * client lib/sync.js exactly): writeRow (PUT with ver = cached+1, silent
 * rebase onto the live row or the deleted maxver floor, stale_epoch
 * refetch + one retry, 429 Retry-After pacing bounded to 5 pauses / 30s),
 * refetchKeysAfterEpochMove (the correct refetchKeys hook for stale_epoch:
 * GET /config, re-unwrap AES1 from the refreshed wrap with the existing
 * KEK, adopt the new ep — never a re-unlock from the stale invite),
 * deleteRow (ver-conditioned DELETE with bounded re-delete), pushNotes
 * (working-set-aware saves with §13 roll-off: a 65th note evicts the
 * OLDEST by edited_at via a ver-conditioned DELETE) and deleteNote.
 * Still debug-grade: the package does NOT touch Notesnook's internal
 * database, and keys stay caller-owned (RAM-only in the debug screen).
 */

import {
  base64ToBytes,
  bytesToHex,
  ClockSyncError,
  type ClockKeys,
  decryptRow,
  type DecryptedRow,
  deriveSubkeys,
  encryptRow,
  randomBytes,
  unwrapAes1
} from "./crypto.js";
import {
  ClockClient,
  pullRows,
  type PutRowOutcome,
  RateLimitError,
  StaleEpochError
} from "./client.js";

export const NOTE_NAMESPACE = "note:";
export const NOTES_WORKING_SET_CAP = 64;

const UUID4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** True for ids in this package's "note:{uuid4}" namespace (§17/§9). */
export function isNoteId(id: string): boolean {
  return (
    id.startsWith(NOTE_NAMESPACE) &&
    UUID4_RE.test(id.slice(NOTE_NAMESPACE.length))
  );
}

/** Note row payload (client convention, see module docstring). */
export interface NotePayload {
  title: string;
  text: string;
  /** u32 Unix seconds. */
  edited_at: number;
  pinned: boolean;
}

/** A decrypted note row mapped onto the v1 read model. */
export interface NoteRow {
  id: string;
  ver: number;
  ep: number;
  title: string;
  text: string;
  editedAt: number;
  pinned: boolean;
}

/** Shape-validates a decrypted note payload (unknown fields ignored, §5). */
export function validateNotePayload(payload: unknown): NotePayload {
  const note = payload as Record<string, unknown> | null;
  if (note === null || typeof note !== "object" || Array.isArray(note))
    throw new ClockSyncError("note_invalid", "note payload must be an object");
  if (typeof note.title !== "string")
    throw new ClockSyncError(
      "note_invalid",
      "note payload: title must be a string"
    );
  if (typeof note.text !== "string")
    throw new ClockSyncError(
      "note_invalid",
      "note payload: text must be a string"
    );
  if (
    typeof note.edited_at !== "number" ||
    !Number.isInteger(note.edited_at) ||
    note.edited_at < 0 ||
    note.edited_at > 0xffffffff
  )
    throw new ClockSyncError(
      "note_invalid",
      "note payload: edited_at must be a u32 (Unix seconds)"
    );
  if (typeof note.pinned !== "boolean")
    throw new ClockSyncError(
      "note_invalid",
      "note payload: pinned must be a boolean"
    );
  return {
    title: note.title,
    text: note.text,
    edited_at: note.edited_at,
    pinned: note.pinned
  };
}

/** Maps a decrypted row into a NoteRow; throws on invalid payloads. */
export function noteFromRow(row: DecryptedRow<unknown>): NoteRow {
  const payload = validateNotePayload(row.payload);
  return {
    id: row.id,
    ver: row.ver,
    ep: row.ep,
    title: payload.title,
    text: payload.text,
    editedAt: payload.edited_at,
    pinned: payload.pinned
  };
}

export interface PullNotesOptions {
  cachedVers?: ReadonlyMap<string, number>;
  signal?: AbortSignal;
}

export interface PullNotesResult {
  /** Working set: most recent first, capped at NOTES_WORKING_SET_CAP. */
  notes: NoteRow[];
  /** Cached note ids absent from the manifest (§9a R2: deleted). */
  deleted: string[];
  /** Rows that failed to decrypt (§9a R3: keep cache, never purge). */
  undecryptable: string[];
  /** Server served stale envelopes twice (§9a R1: keep cache). */
  inconsistent: string[];
  /** Rows whose payload violates the note payload shape. */
  malformed: string[];
  /** Manifest rows not fetched because the cache was already current. */
  skipped: string[];
  /** Live rows beyond the working-set cap (kept on the server, not deleted). */
  droppedByCap: number;
  /** note: rows in the manifest (before cap/decrypt outcomes). */
  manifestCount: number;
  /**
   * Malformed manifest entries skipped by the client (§9a R4 typed
   * validation). Not session-fatal: the remaining rows still sync —
   * surfaced like the webui's "(+N bad)" / trudido's
   * TodoSyncReport.badManifestEntries.
   */
  badManifestEntries: number;
  configEp: number;
  keysEp: number;
  /** config.ep != keys.ep: a §15 Type B rekey happened; undecryptable rows
   *  are expected during the re-encryption window (§9a R3). */
  epochMoved: boolean;
}

/**
 * Pulls the note: working set (v1 read model).
 *
 * Reads /config (§3: clients MUST read it at every sync session — the ep is
 * the authority), filters the manifest to the note: namespace, applies the
 * §9a reader obligations via pullRows, validates payloads, sorts by
 * edited_at (descending) and caps at NOTES_WORKING_SET_CAP.
 */
export async function pullNotes(
  client: ClockClient,
  keys: ClockKeys,
  options: PullNotesOptions = {}
): Promise<PullNotesResult> {
  const config = await client.getConfig(options.signal);
  const manifest = await client.getRowsManifest(options.signal);
  const noteEntries = manifest.rows.filter((entry) => isNoteId(entry.id));
  const cachedVers =
    options.cachedVers === undefined
      ? new Map<string, number>()
      : new Map([...options.cachedVers].filter(([id]) => isNoteId(id)));
  const pull = await pullRows(client, keys.kData, noteEntries, {
    cachedVers,
    signal: options.signal
  });
  const notes: NoteRow[] = [];
  const malformed: string[] = [];
  for (const row of pull.rows) {
    try {
      notes.push(noteFromRow(row));
    } catch (error) {
      if (error instanceof ClockSyncError && error.code === "note_invalid") {
        malformed.push(row.id);
        continue;
      }
      throw error;
    }
  }
  notes.sort((a, b) => b.editedAt - a.editedAt || (a.id < b.id ? -1 : 1));
  const droppedByCap = Math.max(0, notes.length - NOTES_WORKING_SET_CAP);
  return {
    notes: notes.slice(0, NOTES_WORKING_SET_CAP),
    deleted: pull.deleted,
    undecryptable: pull.undecryptable,
    inconsistent: pull.inconsistent,
    malformed,
    skipped: pull.skipped,
    droppedByCap,
    manifestCount: noteEntries.length,
    badManifestEntries: manifest.badManifestEntries,
    configEp: config.ep,
    keysEp: keys.ep,
    epochMoved: config.ep !== keys.ep
  };
}

// ------------------------------------------- §9 write surface (v2)

/** Wall-clock pause for 429 pacing (§5/§16); injectable in tests. */
export type SleepFn = (ms: number) => Promise<void>;

const defaultSleep: SleepFn = (ms) =>
  new Promise((resolve) => setTimeout(resolve, ms));

/**
 * §5/§16 pacing budget for a single row write: 429 is backoff, never
 * failure — but bounded (at most 5 pauses and 30s of total sleep, after
 * which the write surfaces a `rate` error), like trudido's writer budget.
 */
export const WRITE_RATE_MAX_RETRIES = 5;
export const WRITE_RATE_BUDGET_MS = 30000;

/** Fresh "note:{uuid4}" id (§6 charset; RFC 4122 version 4, random). */
export function newNoteId(): string {
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10
  const hex = bytesToHex(bytes);
  return (
    NOTE_NAMESPACE +
    `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-` +
    `${hex.slice(16, 20)}-${hex.slice(20, 32)}`
  );
}

export interface WriteRowOptions {
  /** Writer's last-seen ver for this id (§9: PUT carries ver = cached+1). */
  cachedVer?: number;
  /** Writer's last-seen payload; the base for the first intent pass. */
  cachedPayload?: NotePayload | null;
  signal?: AbortSignal;
  sleep?: SleepFn;
  /**
   * On 400 stale_epoch (§9): refetch /config and re-derive (re-unlock).
   * Returning null means "re-unlock required" (§15 Type B) and surfaces
   * as a stale_epoch error. Only ONE retry is attempted.
   */
  refetchKeys?: () => Promise<ClockKeys | null>;
  /** Bounded silent-rebase retries (§9); default 3, like lib/sync.js. */
  maxRebase?: number;
}

export interface WriteRowResult {
  id: string;
  ver: number;
  ep: number;
  payload: NotePayload;
}

/**
 * §9 PUT for a note row, mirroring lib/sync.js writeRow exactly:
 *
 *   - ver = cachedVer + 1, fresh nonce per write (§6);
 *   - 200 + envelope at our ver   -> stored, done;
 *   - 200 + live envelope          -> silent rebase: decrypt, ADOPT the
 *     server row, RE-APPLY the intent (the `intent` function receives
 *     the adopted payload), retry at adopted ver + 1 (bounded);
 *   - 200 + {deleted:true, ver}    -> rebase onto the maxver floor:
 *     retry at maxver + 1 (bounded);
 *   - 400 stale_epoch              -> refetchKeys() and retry ONCE at the
 *     same ver under the new epoch (or surface: re-unlock required);
 *   - 429                          -> Retry-After pause and retry, within
 *     the bounded 5-pause / 30s budget (§5/§16).
 */
export async function writeRow(
  client: ClockClient,
  keys: ClockKeys,
  id: string,
  intent: (base: NotePayload | null) => NotePayload,
  options: WriteRowOptions = {}
): Promise<WriteRowResult> {
  if (!isNoteId(id))
    throw new ClockSyncError(
      "row_invalid",
      `writeRow: "${id}" is not a note:{uuid4} id`
    );
  let currentKeys = keys;
  let baseVer = options.cachedVer ?? 0;
  let basePayload = options.cachedPayload ?? null;
  let rebases = 0;
  let epochRetries = 0;
  let rateRetries = 0;
  let sleptMs = 0;
  const sleep = options.sleep ?? defaultSleep;
  const maxRebase = options.maxRebase ?? 3;
  for (;;) {
    const ver = baseVer + 1;
    const payload = validateNotePayload(intent(basePayload));
    const envelope = await encryptRow(
      currentKeys.kData,
      id,
      ver,
      currentKeys.ep,
      payload
    );
    let outcome: PutRowOutcome;
    try {
      outcome = await client.putRow(id, envelope, options.signal);
    } catch (error) {
      if (error instanceof RateLimitError) {
        // §5/§16: pace and retry, never fail — within the bounded budget.
        if (
          rateRetries >= WRITE_RATE_MAX_RETRIES ||
          sleptMs >= WRITE_RATE_BUDGET_MS
        )
          throw new ClockSyncError(
            "rate",
            `PUT ${id} still rate-limited (429) after ${rateRetries} ` +
              `pauses / ${sleptMs}ms — try again later`
          );
        const pauseMs = Math.min(
          Math.max(1, error.retryAfterSec * 1000),
          WRITE_RATE_BUDGET_MS - sleptMs
        );
        rateRetries++;
        sleptMs += pauseMs;
        await sleep(pauseMs);
        continue;
      }
      if (error instanceof StaleEpochError) {
        // §9: ep moved — refetch /config, re-derive, retry ONCE (same ver,
        // fresh nonce, new ep).
        if (epochRetries >= 1 || options.refetchKeys === undefined)
          throw error;
        epochRetries++;
        const freshKeys = await options.refetchKeys();
        if (freshKeys === null || freshKeys === undefined)
          throw new ClockSyncError(
            "stale_epoch",
            `PUT ${id}: epoch moved — re-unlock required (§15 Type B)`
          );
        currentKeys = freshKeys;
        continue;
      }
      throw error;
    }
    if (outcome.type === "deleted") {
      // Silent rebase onto the deleted floor: adopt maxver, retry maxver+1.
      if (rebases++ >= maxRebase)
        throw new ClockSyncError(
          "rebase",
          `PUT ${id}: rebase (deleted floor) did not converge after ` +
            `${maxRebase} retries`
        );
      baseVer = outcome.ver;
      basePayload = null;
      continue;
    }
    if (outcome.envelope.ver === ver)
      return { id, ver, ep: currentKeys.ep, payload };
    // Silent rebase onto the live row: adopt, re-apply intent, ver+1.
    if (rebases++ >= maxRebase)
      throw new ClockSyncError(
        "rebase",
        `PUT ${id}: rebase (live row) did not converge after ` +
          `${maxRebase} retries`
      );
    let adopted: DecryptedRow<unknown>;
    try {
      adopted = await decryptRow<unknown>(currentKeys.kData, outcome.envelope);
    } catch (error) {
      throw new ClockSyncError(
        "rebase",
        `PUT ${id}: rebase envelope does not decrypt under K_data: ` +
          `${String(error)}`
      );
    }
    baseVer = outcome.envelope.ver;
    basePayload = validateNotePayload(adopted.payload);
    continue;
  }
}

export interface RefetchKeysAfterEpochMoveOptions {
  signal?: AbortSignal;
}

/**
 * §9/§15 stale_epoch recovery for the writeRow refetchKeys hook,
 * mirroring the JS reference client's refetchKeysAfterEpochMove exactly
 * (app.js): the phone re-unlock from the STILL-HELD invite JSON is a
 * guaranteed no-op — it re-derives the SAME keys and epoch, so the
 * retry re-sends the same stale ep. Instead:
 *
 *   (a) GET /config with the CURRENT AUTH_UI bearer (§3: the config ep
 *       is the write authority);
 *   (b) ep unchanged -> null (a race, not an epoch move: surface the
 *       stale_epoch error — the user re-unlocks);
 *   (c) password path (keys.kek held): re-unwrap AES1 from the
 *       REFRESHED wrapped blob with the EXISTING KEK (no argon2id
 *       re-run), re-derive subkeys, cross-check the derived AUTH_UI
 *       against the current one (a mismatch means tokens rotated,
 *       §8.4 -> null), adopt the new ep and return the fresh keys;
 *   (d) passwordless invites cannot re-derive -> null (re-unlock with
 *       a fresh invite, §15 Type B).
 *
 * Returning null surfaces as writeRow's "re-unlock required" error. A
 * failed /config fetch (e.g. the bearer was rejected after a token
 * rotation) propagates its typed error, like the reference. The caller
 * owns the keys: adopt the returned keys (RAM-only) for later writes.
 */
export async function refetchKeysAfterEpochMove(
  client: ClockClient,
  keys: ClockKeys,
  options: RefetchKeysAfterEpochMoveOptions = {}
): Promise<ClockKeys | null> {
  const config = await client.getConfig(options.signal);
  if (config.ep === keys.ep) return null; // race, not an epoch move
  if (keys.kek === undefined) return null; // passwordless: cannot re-derive
  let aes1: Uint8Array;
  try {
    aes1 = await unwrapAes1(keys.kek, base64ToBytes(config.wrapped));
  } catch {
    return null; // wrap moved under a new password (§15 Type A) -> re-unlock
  }
  const subkeys = await deriveSubkeys(aes1);
  if (subkeys.authUiHex !== keys.authUiHex)
    return null; // tokens rotated (§8.4) / AES1 replaced -> re-unlock
  return { ...subkeys, kek: keys.kek, ep: config.ep };
}

export interface DeleteRowOptions {
  signal?: AbortSignal;
  /** Bounded re-delete attempts on rebase; default 2, like lib/sync.js. */
  maxRebase?: number;
}

export interface DeleteRowResult {
  id: string;
  /** maxver floor kept by the server when the row was already absent (§9). */
  floor?: number;
}

/**
 * §9 ver-conditioned DELETE for a note row, mirroring lib/sync.js
 * deleteRow: 200 {} -> idempotent absent; 200 {deleted:true, ver} ->
 * absent, floor recorded; 200 with a ver -> rebase: re-delete at the
 * returned ver (bounded). Non-200 statuses surface as typed errors.
 */
export async function deleteRow(
  client: ClockClient,
  id: string,
  ver: number,
  options: DeleteRowOptions = {}
): Promise<DeleteRowResult> {
  if (!isNoteId(id))
    throw new ClockSyncError(
      "row_invalid",
      `deleteRow: "${id}" is not a note:{uuid4} id`
    );
  let currentVer = ver;
  const maxRebase = options.maxRebase ?? 2;
  for (let attempt = 0; attempt <= maxRebase; attempt++) {
    const outcome = await client.deleteRow(id, currentVer, options.signal);
    if (outcome.type === "absent") return { id };
    if (outcome.type === "deleted") return { id, floor: outcome.ver };
    currentVer = outcome.ver; // writer's new last-seen ver; re-delete
  }
  throw new ClockSyncError(
    "rebase",
    `DELETE ${id}: rebase did not converge after ${maxRebase + 1} attempts`
  );
}

/** Note-model alias for deleteRow (§9 ver-conditioned DELETE). */
export async function deleteNote(
  client: ClockClient,
  id: string,
  ver: number,
  options: DeleteRowOptions = {}
): Promise<DeleteRowResult> {
  return deleteRow(client, id, ver, options);
}

// ------------------------------------------- §13 roll-off + pushNotes

/** A note to push (save). Omit `id` to create a fresh note:{uuid4} row. */
export interface PushNoteInput {
  id?: string;
  title: string;
  text: string;
  pinned?: boolean;
  /** u32 Unix seconds; defaults to "now" (a save bumps edited_at). */
  editedAt?: number;
}

export interface PushNotesOptions {
  /**
   * The caller's working set (e.g. the last pullNotes result). Drives the
   * §13 roll-off: pushing a NEW note over the 64-row cap evicts the
   * OLDEST note by edited_at via a ver-conditioned DELETE. Updates to
   * existing notes never evict.
   */
  currentNotes?: readonly NoteRow[];
  signal?: AbortSignal;
  sleep?: SleepFn;
  refetchKeys?: () => Promise<ClockKeys | null>;
  /** Clock seam (tests); default: Date.now() in Unix seconds. */
  now?: () => number;
}

export interface PushedNote {
  id: string;
  ver: number;
  ep: number;
  title: string;
  text: string;
  editedAt: number;
  pinned: boolean;
}

export interface EvictedNote {
  id: string;
  /** Server-kept maxver floor when the row was already absent (§9). */
  floor?: number;
}

export interface PushNotesResult {
  pushed: PushedNote[];
  /** Oldest-by-edited_at rows rolled off with a ver-conditioned DELETE. */
  evicted: EvictedNote[];
}

/** Oldest working-set row by edited_at, never one just pushed by us. */
function oldestEvictable(
  workingSet: ReadonlyMap<string, NoteRow>,
  protectedIds: ReadonlySet<string>
): NoteRow | undefined {
  let oldest: NoteRow | undefined;
  for (const note of workingSet.values()) {
    if (protectedIds.has(note.id)) continue;
    if (
      oldest === undefined ||
      note.editedAt < oldest.editedAt ||
      (note.editedAt === oldest.editedAt && note.id < oldest.id)
    )
      oldest = note;
  }
  return oldest;
}

/**
 * Saves notes (§9 write path) keeping the 64-note working set: each note
 * is PUT with ver = cached+1 and edited_at = now (§13 roll-off evicts the
 * oldest by edited_at via a ver-conditioned DELETE when a NEW note pushes
 * the set over the cap; notes pushed in this same call are never evicted).
 */
export async function pushNotes(
  client: ClockClient,
  keys: ClockKeys,
  notes: readonly PushNoteInput[],
  options: PushNotesOptions = {}
): Promise<PushNotesResult> {
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const workingSet = new Map<string, NoteRow>();
  for (const note of options.currentNotes ?? []) workingSet.set(note.id, note);
  const pushed: PushedNote[] = [];
  const evicted: EvictedNote[] = [];
  for (const input of notes) {
    if (input.id !== undefined && !isNoteId(input.id))
      throw new ClockSyncError(
        "row_invalid",
        `pushNotes: "${input.id}" is not a note:{uuid4} id`
      );
    const id = input.id ?? newNoteId();
    const editedAt = input.editedAt ?? now();
    const payload: NotePayload = {
      title: input.title,
      text: input.text,
      edited_at: editedAt,
      pinned: input.pinned ?? false
    };
    const cached = workingSet.get(id);
    const written = await writeRow(client, keys, id, () => payload, {
      cachedVer: cached?.ver,
      signal: options.signal,
      sleep: options.sleep,
      refetchKeys: options.refetchKeys
    });
    const saved: PushedNote = {
      id,
      ver: written.ver,
      ep: written.ep,
      title: payload.title,
      text: payload.text,
      editedAt,
      pinned: payload.pinned
    };
    workingSet.set(id, { ...saved, editedAt });
    pushed.push(saved);
    while (workingSet.size > NOTES_WORKING_SET_CAP) {
      const victim = oldestEvictable(
        workingSet,
        new Set(pushed.map((note) => note.id))
      );
      if (victim === undefined) break; // only rows from this push remain
      const removed = await deleteRow(client, victim.id, victim.ver, {
        signal: options.signal
      });
      workingSet.delete(victim.id);
      evicted.push(
        removed.floor === undefined
          ? { id: victim.id }
          : { id: victim.id, floor: removed.floor }
      );
    }
  }
  return { pushed, evicted };
}
