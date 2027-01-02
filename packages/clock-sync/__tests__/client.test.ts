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

import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  BadRequestError,
  bytesToBase64,
  bytesToHex,
  ClockClient,
  decryptRow,
  deriveSubkeys,
  encryptRow,
  ForbiddenError,
  NetworkError,
  NotFoundError,
  planSync,
  pullRows,
  randomBytes,
  RateLimitError,
  StaleEpochError,
  UnauthenticatedError
} from "../src/index.js";

interface MockResponse {
  status: number;
  body?: string;
  headers?: Record<string, string>;
}

/**
 * Sequential mock fetch: every respond() enqueues one response per call to
 * that URL (FIFO); once the queue is empty the last response repeats.
 */
function createMockFetch() {
  const responses = new Map<string, MockResponse[]>();
  const last = new Map<string, MockResponse>();
  const calls: { url: string; init: RequestInit | undefined }[] = [];
  const fetchMock = vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    const queue = responses.get(url);
    const response =
      queue !== undefined && queue.length > 0
        ? (queue.shift() as MockResponse)
        : last.get(url);
    if (response === undefined) return new Response("", { status: 404 });
    last.set(url, response);
    return new Response(response.body ?? "", {
      status: response.status,
      headers: response.headers
    });
  });
  return {
    fetchMock: fetchMock as unknown as typeof fetch,
    respond(url: string, response: MockResponse) {
      const queue = responses.get(url) ?? [];
      queue.push(response);
      responses.set(url, queue);
    },
    calls
  };
}

const BASE_URL = "https://clock.test";

function validConfig(overrides: Record<string, unknown> = {}) {
  return {
    kdf: "argon2id",
    kdf_params: { m_kib: 65536, t: 3, p: 1 },
    salt: bytesToHex(randomBytes(16)),
    wrapped: bytesToBase64(randomBytes(60)),
    ep: 1,
    ver: 1,
    ...overrides
  };
}

async function makeClient(fetchImpl: typeof fetch) {
  const subkeys = await deriveSubkeys(randomBytes(32));
  const client = new ClockClient({
    baseUrl: BASE_URL,
    authUiHex: subkeys.authUiHex,
    fetchImpl
  });
  return { client, subkeys };
}

describe("ClockClient transport (§4/§5)", () => {
  let mock: ReturnType<typeof createMockFetch>;

  beforeEach(() => {
    mock = createMockFetch();
  });

  it("sends the bearer on every request (§4)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    mock.respond(`${BASE_URL}/version`, {
      status: 200,
      body: '{"proto":"5.1"}'
    });
    expect(await client.getVersion()).toBe("5.1");
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0].init?.headers).toMatchObject({
      Authorization: `Bearer ${client.authUiHex}`
    });
  });

  it("rejects a malformed bearer and a non-http baseUrl", async () => {
    expect(
      () => new ClockClient({ baseUrl: BASE_URL, authUiHex: "abc" })
    ).toThrow(/hex/);
    expect(
      () => new ClockClient({ baseUrl: "ftp://x", authUiHex: "a".repeat(64) })
    ).toThrow(/baseUrl/);
  });

  it("maps an empty-body 404 to UnauthenticatedError (silent drop, L3)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    mock.respond(`${BASE_URL}/config`, { status: 404 });
    await expect(client.getConfig()).rejects.toBeInstanceOf(
      UnauthenticatedError
    );
  });

  it("maps 404 not_found to NotFoundError (§5 asymmetry)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    mock.respond(`${BASE_URL}/rows/note:abc`, {
      status: 404,
      body: '{"error":"not_found"}'
    });
    await expect(client.getRow("note:abc")).rejects.toBeInstanceOf(
      NotFoundError
    );
  });

  it("maps 400 stale_epoch and generic 400s", async () => {
    const { client } = await makeClient(mock.fetchMock);
    mock.respond(`${BASE_URL}/config`, {
      status: 400,
      body: '{"error":"stale_epoch"}'
    });
    await expect(client.getConfig()).rejects.toBeInstanceOf(StaleEpochError);
    mock.respond(`${BASE_URL}/config`, {
      status: 400,
      body: '{"error":"bad_json"}'
    });
    await expect(client.getConfig()).rejects.toBeInstanceOf(BadRequestError);
  });

  it("maps 403 to ForbiddenError and 429 to RateLimitError with Retry-After", async () => {
    const { client } = await makeClient(mock.fetchMock);
    mock.respond(`${BASE_URL}/rows`, { status: 403 });
    await expect(client.getRowsManifest()).rejects.toBeInstanceOf(
      ForbiddenError
    );
    mock.respond(`${BASE_URL}/rows`, {
      status: 429,
      body: '{"error":"rate"}',
      headers: { "Retry-After": "3" }
    });
    const promise = client.getRowsManifest();
    await expect(promise).rejects.toBeInstanceOf(RateLimitError);
    await expect(promise).rejects.toMatchObject({ retryAfterSec: 3 });
  });

  it("maps transport failures to NetworkError", async () => {
    const failing = vi.fn(async () => {
      throw new TypeError("fetch failed");
    });
    const { client } = await makeClient(failing as unknown as typeof fetch);
    await expect(client.getVersion()).rejects.toBeInstanceOf(NetworkError);
  });

  it("validates /config shape per §9a R4 (ep=0, salt, wrapped, kdf)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    const cases: Record<string, unknown>[] = [
      validConfig({ ep: 0 }),
      validConfig({ ep: 1.5 }),
      validConfig({ salt: "xyz" }),
      validConfig({ salt: bytesToHex(randomBytes(15)) }),
      validConfig({ wrapped: bytesToBase64(randomBytes(59)) }),
      validConfig({ kdf: "scrypt" }),
      validConfig({ kdf_params: null }),
      validConfig({ ver: 0 })
    ];
    for (const config of cases) {
      mock.respond(`${BASE_URL}/config`, {
        status: 200,
        body: JSON.stringify(config)
      });
      await expect(client.getConfig()).rejects.toMatchObject({
        name: "ProtocolError"
      });
    }
    mock.respond(`${BASE_URL}/config`, {
      status: 200,
      body: JSON.stringify(validConfig())
    });
    await expect(client.getConfig()).resolves.toMatchObject({ ep: 1 });
  });

  it("skips and counts malformed manifest entries (§9a R4, not session-fatal)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    const good = [
      { id: "note:123e4567-e89b-42d3-a456-426614174000", ver: 2, ep: 1 },
      { id: "todo:123e4567-e89b-42d3-a456-426614174000", ver: 1, ep: 3 }
    ];
    mock.respond(`${BASE_URL}/rows`, {
      status: 200,
      body: JSON.stringify({
        rows: [
          ...good,
          { id: "NOT-VALID", ver: 1, ep: 1 }, // §6 charset violation
          "garbage", // not an object
          null,
          { id: "note:123e4567-e89b-42d3-a456-426614174001", ver: 0, ep: 1 },
          { id: "note:123e4567-e89b-42d3-a456-426614174002", ver: 1, ep: 1.5 },
          { ver: 1, ep: 1 }, // missing id
          [] // an array is not an entry
        ]
      })
    });
    const manifest = await client.getRowsManifest();
    expect(manifest.rows).toEqual(good);
    expect(manifest.badManifestEntries).toBe(7);
  });

  it("rejects a manifest whose top-level rows is not an array (server-shape break)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    for (const body of ['{"rows":"nope"}', "{}", '"[]"', "null"]) {
      mock.respond(`${BASE_URL}/rows`, { status: 200, body });
      await expect(client.getRowsManifest()).rejects.toMatchObject({
        name: "ProtocolError"
      });
    }
  });

  it("rejects a bad row id before hitting the wire (§6 charset)", async () => {
    const { client } = await makeClient(mock.fetchMock);
    await expect(client.getRow("UPPERCASE")).rejects.toMatchObject({
      code: "row_invalid"
    });
    expect(mock.calls).toHaveLength(0); // getRow never hit the wire
  });
});

// ------------------------------------------------ §9a R1/R2 sync planning

describe("planSync (§9a R1 ver floor + R2 live set)", () => {
  it("skips cached-current rows and reports deleted ids", () => {
    const manifest = [
      { id: "a", ver: 2, ep: 1 },
      { id: "b", ver: 1, ep: 1 }
    ];
    const cachedVers = new Map([
      ["a", 1],
      ["b", 1],
      ["c", 5]
    ]);
    const plan = planSync(manifest, cachedVers);
    expect(plan.toFetch).toEqual([{ id: "a", ver: 2, ep: 1 }]);
    expect(plan.deleted).toEqual(["c"]);
  });
});

describe("pullRows (§9a R1/R2/R3 over the wire)", () => {
  it("applies the ver floor, live set and epoch-move rules", async () => {
    const mock = createMockFetch();
    const { client, subkeys } = await makeClient(mock.fetchMock);
    const kData = subkeys.kData;

    const idFresh = "todo:aaaaaaaa-0000-4000-8000-000000000001";
    const idStale = "todo:aaaaaaaa-0000-4000-8000-000000000002";
    const idRecovers = "todo:aaaaaaaa-0000-4000-8000-000000000003";
    const idCurrent = "todo:aaaaaaaa-0000-4000-8000-000000000004";
    const idGarbage = "todo:aaaaaaaa-0000-4000-8000-000000000005";
    const idGone = "note:ffffffff-0000-4000-8000-000000000001";

    const fresh = await encryptRow(kData, idFresh, 1, 1, { text: "fresh" });
    const staleEnvelope = await encryptRow(kData, idStale, 3, 1, {
      text: "stale"
    });
    const staleThenFresh = await encryptRow(kData, idRecovers, 2, 1, {
      text: "recovered"
    });
    const garbage = {
      id: idGarbage,
      ver: 1,
      ep: 1,
      nonce: bytesToBase64(randomBytes(12)),
      ct: bytesToBase64(randomBytes(48))
    };

    const manifest = [
      { id: idFresh, ver: 1, ep: 1 },
      { id: idStale, ver: 5, ep: 1 },
      { id: idRecovers, ver: 2, ep: 1 },
      { id: idCurrent, ver: 3, ep: 1 },
      { id: idGarbage, ver: 1, ep: 1 }
    ];
    mock.respond(`${BASE_URL}/rows`, {
      status: 200,
      body: JSON.stringify({ rows: manifest })
    });
    mock.respond(`${BASE_URL}/rows/${idFresh}`, {
      status: 200,
      body: JSON.stringify(fresh)
    });
    // R1: serves ver 3 <= cached 3 twice -> detectably inconsistent.
    mock.respond(`${BASE_URL}/rows/${idStale}`, {
      status: 200,
      body: JSON.stringify(staleEnvelope)
    });
    mock.respond(`${BASE_URL}/rows/${idStale}`, {
      status: 200,
      body: JSON.stringify(staleEnvelope)
    });
    // R1: serves stale once, then the fresh envelope -> accepted.
    const staleOnce = await encryptRow(kData, idRecovers, 1, 1, {});
    mock.respond(`${BASE_URL}/rows/${idRecovers}`, {
      status: 200,
      body: JSON.stringify(staleOnce)
    });
    mock.respond(`${BASE_URL}/rows/${idRecovers}`, {
      status: 200,
      body: JSON.stringify(staleThenFresh)
    });
    mock.respond(`${BASE_URL}/rows/${idGarbage}`, {
      status: 200,
      body: JSON.stringify(garbage)
    });

    const result = await pullRows(client, kData, manifest, {
      cachedVers: new Map([
        [idStale, 3],
        [idRecovers, 1],
        [idCurrent, 3],
        [idGone, 1]
      ])
    });

    expect(result.rows.map((row) => row.id)).toEqual([idFresh, idRecovers]);
    expect(result.rows[0].payload).toEqual({ text: "fresh" });
    expect(result.rows[1].payload).toEqual({ text: "recovered" });
    expect(result.inconsistent).toEqual([idStale]);
    expect(result.undecryptable).toEqual([idGarbage]);
    expect(result.deleted).toEqual([idGone]);
    expect(result.skipped).toEqual([idCurrent]);
    expect(
      mock.calls.filter((call) => call.url.endsWith(idCurrent))
    ).toHaveLength(0);
    expect(
      mock.calls.filter((call) => call.url.endsWith(idStale))
    ).toHaveLength(2); // drop + re-fetch once (§9a R1)

    // The recovered envelope decrypts standalone with its own ver/ep.
    const decrypted = await decryptRow(kData, staleThenFresh);
    expect(decrypted.ver).toBe(2);
  });
});
