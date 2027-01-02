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

import { describe, expect, it, vi } from "vitest";
import {
  bytesToBase64,
  bytesToHex,
  ClockClient,
  type ClockKeys,
  concatBytes,
  decryptRow,
  deleteNote,
  deriveKekFromPassword,
  deriveSubkeys,
  encryptRow,
  gcmEncrypt,
  isNoteId,
  newNoteId,
  NOTE_NAMESPACE,
  NOTES_WORKING_SET_CAP,
  noteFromRow,
  type NotePayload,
  type NoteRow,
  parseInvite,
  pullNotes,
  pushNotes,
  randomBytes,
  refetchKeysAfterEpochMove,
  type RowManifestEntry,
  utf8ToBytes,
  validateNotePayload,
  writeRow
} from "../src/index.js";

function noteId(index: number): string {
  // Deterministic, valid §6 ids in the note: namespace (uuid4 shape).
  return (
    NOTE_NAMESPACE +
    index.toString(16).padStart(8, "0") +
    "-0000-4000-8000-000000000000"
  );
}

describe("note: namespace (§17 client convention)", () => {
  it("recognizes only note:{uuid4} ids", () => {
    expect(isNoteId(noteId(1))).toBe(true);
    expect(isNoteId("note:123e4567-e89b-42d3-a456-426614174000")).toBe(true);
    expect(isNoteId("note:not-a-uuid")).toBe(false);
    expect(isNoteId("note:123E4567-E89B-42D3-A456-426614174000")).toBe(false);
    expect(isNoteId("todo:123e4567-e89b-42d3-a456-426614174000")).toBe(false);
    expect(isNoteId("cal:20260101")).toBe(false);
  });

  it("validates payload shape (title/text/edited_at/pinned)", () => {
    expect(
      validateNotePayload({
        title: "t",
        text: "b",
        edited_at: 1700000000,
        pinned: false
      })
    ).toEqual({ title: "t", text: "b", edited_at: 1700000000, pinned: false });
    // Unknown fields are ignored (§5 forward compatibility).
    expect(
      validateNotePayload({
        title: "t",
        text: "b",
        edited_at: 1,
        pinned: true,
        extra: "ignored"
      })
    ).toEqual({ title: "t", text: "b", edited_at: 1, pinned: true });
    expect(() =>
      validateNotePayload({ title: 5, text: "b", edited_at: 1, pinned: true })
    ).toThrow();
    expect(() =>
      validateNotePayload({
        title: "t",
        text: "b",
        edited_at: -1,
        pinned: true
      })
    ).toThrow();
    expect(() =>
      validateNotePayload({
        title: "t",
        text: "b",
        edited_at: 1.5,
        pinned: true
      })
    ).toThrow();
    expect(() =>
      validateNotePayload({
        title: "t",
        text: "b",
        edited_at: 1,
        pinned: "yes"
      })
    ).toThrow();
    expect(() => validateNotePayload("nope")).toThrow();
  });

  it("noteFromRow maps a decrypted row onto the read model", () => {
    const row = {
      id: noteId(3),
      ver: 2,
      ep: 1,
      payload: { title: "Shopping", text: "milk", edited_at: 42, pinned: true }
    };
    expect(noteFromRow(row)).toEqual({
      id: noteId(3),
      ver: 2,
      ep: 1,
      title: "Shopping",
      text: "milk",
      editedAt: 42,
      pinned: true
    });
    expect(() =>
      noteFromRow({ ...row, payload: { title: "x", text: "y", edited_at: 1 } })
    ).toThrow();
  });
});

// --------------------------------------------------------- pullNotes e2e

interface MockResponse {
  status: number;
  body?: string;
  headers?: Record<string, string>;
}

function createMockFetch() {
  const responses = new Map<string, MockResponse[]>();
  const calls: string[] = [];
  const fetchMock = async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    const queue = responses.get(url);
    const response =
      queue !== undefined && queue.length > 0 ? queue[0] : undefined;
    if (response === undefined) return new Response("", { status: 404 });
    return new Response(response.body ?? "", {
      status: response.status,
      headers: response.headers
    });
  };
  return {
    fetchMock: fetchMock as unknown as typeof fetch,
    respond(url: string, response: MockResponse) {
      responses.set(url, [response]);
    },
    calls
  };
}

const BASE_URL = "https://clock.test";

describe("pullNotes (v1 read model end-to-end)", () => {
  it("pulls, validates, sorts and caps the working set", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const keys: ClockKeys = { ...subkeys, ep: 1 };
    const mock = createMockFetch();
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: subkeys.authUiHex,
      fetchImpl: mock.fetchMock
    });

    const total = 70; // deliberately beyond the 64-row working-set cap
    const manifest: RowManifestEntry[] = [];
    const malformedId = noteId(68);
    const undecryptableId = noteId(69);
    for (let i = 0; i < total; i++) {
      const id = noteId(i);
      manifest.push({ id, ver: 1, ep: 1 });
      let envelope;
      if (i === 69) {
        envelope = {
          id,
          ver: 1,
          ep: 1,
          nonce: bytesToBase64(randomBytes(12)),
          ct: bytesToBase64(randomBytes(64))
        };
      } else if (i === 68) {
        envelope = await encryptRow(keys.kData, id, 1, 1, {
          title: 5,
          text: "malformed",
          edited_at: 1700000000 - i,
          pinned: false
        });
      } else {
        envelope = await encryptRow(keys.kData, id, 1, 1, {
          title: `Note ${i}`,
          text: `Body ${i}`,
          edited_at: 1700000000 - i,
          pinned: i % 2 === 0
        });
      }
      mock.respond(`${BASE_URL}/rows/${id}`, {
        status: 200,
        body: JSON.stringify(envelope)
      });
    }
    // Non-note rows share the flat store; the namespace filter skips them.
    manifest.push({ id: "cal:20260101", ver: 1, ep: 1 });
    manifest.push({
      id: "todo:123e4567-e89b-42d3-a456-426614174000",
      ver: 1,
      ep: 1
    });
    manifest.push({
      id: "alm:123e4567-e89b-42d3-a456-426614174000",
      ver: 1,
      ep: 1
    });

    mock.respond(`${BASE_URL}/config`, {
      status: 200,
      body: JSON.stringify({
        kdf: "argon2id",
        kdf_params: { m_kib: 65536, t: 3, p: 1 },
        salt: bytesToHex(randomBytes(16)),
        wrapped: bytesToBase64(randomBytes(60)),
        ep: 1,
        ver: 1
      })
    });
    mock.respond(`${BASE_URL}/rows`, {
      status: 200,
      body: JSON.stringify({ rows: manifest })
    });

    const cachedVers = new Map<string, number>([
      [noteId(0), 1], // already current -> skipped, not fetched
      [noteId(255), 4] // absent from the manifest -> deleted (R2)
    ]);

    const result = await pullNotes(client, keys, { cachedVers });

    expect(result.manifestCount).toBe(total);
    expect(result.notes).toHaveLength(NOTES_WORKING_SET_CAP);
    expect(result.droppedByCap).toBe(3); // 67 valid - 64 kept
    expect(result.skipped).toEqual([noteId(0)]);
    expect(result.deleted).toEqual([noteId(255)]);
    expect(result.undecryptable).toEqual([undecryptableId]);
    expect(result.malformed).toEqual([malformedId]);
    expect(result.epochMoved).toBe(false);
    expect(result.configEp).toBe(1);

    // Sorted most-recent-first; the skipped (cached-current) row is not
    // re-listed — the caller merges it from its own cache.
    expect(result.notes[0].title).toBe("Note 1");
    expect(result.notes[1].title).toBe("Note 2");
    expect(
      result.notes.every(
        (note, i) => i === 0 || result.notes[i - 1].editedAt >= note.editedAt
      )
    ).toBe(true);

    // Namespace filter: only note: rows were fetched; the skipped row and
    // the non-note rows never hit the wire.
    const rowFetches = mock.calls.filter((url) => url.includes("/rows/"));
    expect(rowFetches).toHaveLength(total - 1);
    expect(mock.calls.includes(`${BASE_URL}/rows/${noteId(0)}`)).toBe(false);
    expect(mock.calls.includes(`${BASE_URL}/rows/cal:20260101`)).toBe(false);
  });

  it("reports an epoch move (§9a R3 window) without purging anything", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const keys: ClockKeys = { ...subkeys, ep: 1 };
    const mock = createMockFetch();
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: subkeys.authUiHex,
      fetchImpl: mock.fetchMock
    });
    const id = noteId(1);
    const envelope = await encryptRow(keys.kData, id, 1, 2, {
      title: "re-keyed",
      text: "body",
      edited_at: 9,
      pinned: false
    });
    mock.respond(`${BASE_URL}/config`, {
      status: 200,
      body: JSON.stringify({
        kdf: "argon2id",
        kdf_params: { m_kib: 65536, t: 3, p: 1 },
        salt: bytesToHex(randomBytes(16)),
        wrapped: bytesToBase64(randomBytes(60)),
        ep: 2,
        ver: 3
      })
    });
    mock.respond(`${BASE_URL}/rows`, {
      status: 200,
      body: JSON.stringify({ rows: [{ id, ver: 1, ep: 2 }] })
    });
    mock.respond(`${BASE_URL}/rows/${id}`, {
      status: 200,
      body: JSON.stringify(envelope)
    });
    const result = await pullNotes(client, keys);
    expect(result.epochMoved).toBe(true);
    expect(result.keysEp).toBe(1);
    expect(result.configEp).toBe(2);
    expect(result.notes[0].title).toBe("re-keyed");
  });
});

// ------------------------------------------------- §9 write path (v2)

/**
 * Sequential mock fetch for the write path: responses are queued per
 * `${method} ${url}` (FIFO); an empty queue repeats the last response.
 * Queued bodies mirror the §9 server arbitration exactly (stored/current
 * envelopes, the deleted maxver floor, 400 stale_epoch, 429 + Retry-After).
 */
function createWriteMockFetch() {
  const responses = new Map<string, MockResponse[]>();
  const last = new Map<string, MockResponse>();
  const calls: {
    method: string;
    url: string;
    body?: string;
    headers?: unknown;
  }[] = [];
  const fetchMock = async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({
      method,
      url,
      body: typeof init?.body === "string" ? init.body : undefined,
      headers: init?.headers
    });
    const key = `${method} ${url}`;
    const queue = responses.get(key);
    const response =
      queue !== undefined && queue.length > 0
        ? (queue.shift() as MockResponse)
        : last.get(key);
    if (response === undefined) return new Response("", { status: 404 });
    last.set(key, response);
    return new Response(response.body ?? "", {
      status: response.status,
      headers: response.headers
    });
  };
  return {
    fetchMock: fetchMock as unknown as typeof fetch,
    respond(method: string, url: string, response: MockResponse) {
      const key = `${method} ${url}`;
      const queue = responses.get(key) ?? [];
      queue.push(response);
      responses.set(key, queue);
    },
    calls
  };
}

/** Canned "stored envelope" 200 body (writeRow only inspects its ver). */
function storedEnvelopeBody(id: string, ver: number, ep = 1): string {
  return JSON.stringify({
    id,
    ver,
    ep,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA==",
    ct: "AAAA"
  });
}

function configBody(ep = 1): string {
  return JSON.stringify({
    kdf: "argon2id",
    kdf_params: { m_kib: 65536, t: 3, p: 1 },
    salt: bytesToHex(randomBytes(16)),
    wrapped: bytesToBase64(randomBytes(60)),
    ep,
    ver: 1
  });
}

async function makeWriteClient(fetchImpl: typeof fetch) {
  const subkeys = await deriveSubkeys(randomBytes(32));
  const keys: ClockKeys = { ...subkeys, ep: 1 };
  const client = new ClockClient({
    baseUrl: BASE_URL,
    authUiHex: subkeys.authUiHex,
    fetchImpl
  });
  return { client, keys };
}

describe("writeRow (§9 PUT arbitration, mirrors lib/sync.js)", () => {
  it("happy path: PUT ver = cached+1; the ct decrypts to the intent", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const id = noteId(1);
    const payload: NotePayload = {
      title: "Hello",
      text: "World",
      edited_at: 1700000000,
      pinned: false
    };
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: storedEnvelopeBody(id, 4)
    });
    const result = await writeRow(client, keys, id, () => payload, {
      cachedVer: 3
    });
    expect(result).toMatchObject({ id, ver: 4, ep: 1 });
    expect(mock.calls).toHaveLength(1);
    const sent = JSON.parse(mock.calls[0].body ?? "{}");
    // §9 body: exactly {ver, ep, nonce, ct} — the id rides the URL.
    expect(Object.keys(sent).sort()).toEqual(["ct", "ep", "nonce", "ver"]);
    expect(sent.ver).toBe(4);
    expect(sent.ep).toBe(1);
    const decrypted = await decryptRow(keys.kData, {
      id,
      ver: sent.ver,
      ep: sent.ep,
      nonce: sent.nonce,
      ct: sent.ct
    });
    expect(decrypted.payload).toEqual(payload);
  });

  it("silent rebase (live row): adopts the server row, re-applies intent, retries at ver+1", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const id = noteId(2);
    const serverPayload: NotePayload = {
      title: "server",
      text: "server body",
      edited_at: 42,
      pinned: true
    };
    const live = await encryptRow(keys.kData, id, 5, 1, serverPayload);
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: JSON.stringify(live) // current envelope: ver 5 > our ver 2
    });
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: storedEnvelopeBody(id, 6)
    });
    const intent = (base: NotePayload | null): NotePayload =>
      base === null
        ? { title: "local", text: "local", edited_at: 1, pinned: false }
        : { ...base, title: "rebased" };
    const result = await writeRow(client, keys, id, intent, { cachedVer: 1 });
    expect(result.ver).toBe(6);
    expect(mock.calls).toHaveLength(2);
    const first = JSON.parse(mock.calls[0].body ?? "{}");
    const second = JSON.parse(mock.calls[1].body ?? "{}");
    expect(first.ver).toBe(2); // cached 1 + 1
    expect(second.ver).toBe(6); // adopted 5 + 1
    // The retry re-applied the intent onto the ADOPTED server payload.
    const decrypted = await decryptRow(keys.kData, {
      id,
      ver: 6,
      ep: 1,
      nonce: second.nonce,
      ct: second.ct
    });
    expect(decrypted.payload).toEqual({ ...serverPayload, title: "rebased" });
  });

  it("rebase (deleted floor): adopts maxver and retries at maxver+1", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const id = noteId(3);
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: JSON.stringify({ id, ver: 7, deleted: true })
    });
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: storedEnvelopeBody(id, 8)
    });
    const result = await writeRow(
      client,
      keys,
      id,
      () => ({ title: "t", text: "b", edited_at: 1, pinned: false }),
      { cachedVer: 1 }
    );
    expect(result.ver).toBe(8);
    expect(mock.calls).toHaveLength(2);
    expect(JSON.parse(mock.calls[0].body ?? "{}").ver).toBe(2); // cached+1
    expect(JSON.parse(mock.calls[1].body ?? "{}").ver).toBe(8); // maxver+1
  });

  it("stale_epoch: refetches keys and retries ONCE under the new ep", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const freshSubkeys = await deriveSubkeys(randomBytes(32));
    const freshKeys: ClockKeys = { ...freshSubkeys, ep: 2 };
    const id = noteId(4);
    const payload: NotePayload = {
      title: "t",
      text: "b",
      edited_at: 1,
      pinned: false
    };
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 400,
      body: '{"error":"stale_epoch"}'
    });
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: storedEnvelopeBody(id, 1, 2)
    });
    const refetchKeys = vi.fn(async () => freshKeys);
    const result = await writeRow(client, keys, id, () => payload, {
      refetchKeys
    });
    expect(result).toMatchObject({ ver: 1, ep: 2 });
    expect(refetchKeys).toHaveBeenCalledTimes(1);
    expect(mock.calls).toHaveLength(2);
    const second = JSON.parse(mock.calls[1].body ?? "{}");
    expect(second.ver).toBe(1); // same ver, fresh nonce, new ep
    expect(second.ep).toBe(2);
    // The retry was encrypted under the FRESH K_data.
    const decrypted = await decryptRow(freshKeys.kData, {
      id,
      ver: 1,
      ep: 2,
      nonce: second.nonce,
      ct: second.ct
    });
    expect(decrypted.payload).toEqual(payload);

    // A second stale_epoch on the retry surfaces (only ONE retry).
    const mock2 = createWriteMockFetch();
    const client2 = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock2.fetchMock
    });
    mock2.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 400,
      body: '{"error":"stale_epoch"}'
    });
    const refetch2 = vi.fn(async () => freshKeys);
    await expect(
      writeRow(client2, keys, id, () => payload, { refetchKeys: refetch2 })
    ).rejects.toMatchObject({ name: "StaleEpochError" });
    expect(refetch2).toHaveBeenCalledTimes(1);
    expect(mock2.calls).toHaveLength(2);

    // Without a refetchKeys hook the error surfaces immediately.
    const mock3 = createWriteMockFetch();
    const client3 = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock3.fetchMock
    });
    mock3.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 400,
      body: '{"error":"stale_epoch"}'
    });
    await expect(
      writeRow(client3, keys, id, () => payload)
    ).rejects.toMatchObject({ name: "StaleEpochError" });
    expect(mock3.calls).toHaveLength(1);
  });

  it("429: Retry-After pacing within the bounded 5-pause / 30s budget", async () => {
    // Recovers: two 429s (Retry-After: 2) then stored.
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const id = noteId(5);
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 429,
      body: '{"error":"rate"}',
      headers: { "Retry-After": "2" }
    });
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 429,
      body: '{"error":"rate"}',
      headers: { "Retry-After": "2" }
    });
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: storedEnvelopeBody(id, 1)
    });
    const sleep = vi.fn(async () => {});
    const result = await writeRow(
      client,
      keys,
      id,
      () => ({ title: "t", text: "b", edited_at: 1, pinned: false }),
      { sleep }
    );
    expect(result.ver).toBe(1);
    expect(sleep.mock.calls).toEqual([[2000], [2000]]);
    expect(mock.calls).toHaveLength(3);

    // Budget bound: Retry-After 10s — three pauses reach the 30s budget,
    // the fourth 429 gives up instead of sleeping past it.
    const mock2 = createWriteMockFetch();
    const client2 = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock2.fetchMock
    });
    const id2 = noteId(6);
    mock2.respond("PUT", `${BASE_URL}/rows/${id2}`, {
      status: 429,
      body: '{"error":"rate"}',
      headers: { "Retry-After": "10" }
    });
    const sleep2 = vi.fn(async () => {});
    await expect(
      writeRow(
        client2,
        keys,
        id2,
        () => ({ title: "t", text: "b", edited_at: 1, pinned: false }),
        { sleep: sleep2 }
      )
    ).rejects.toMatchObject({ code: "rate" });
    expect(mock2.calls).toHaveLength(4);
    expect(sleep2.mock.calls).toEqual([[10000], [10000], [10000]]);

    // Retry-count bound: no Retry-After header (defaults to 1s) — gives
    // up after 5 pauses / 6 attempts.
    const mock3 = createWriteMockFetch();
    const client3 = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock3.fetchMock
    });
    const id3 = noteId(7);
    mock3.respond("PUT", `${BASE_URL}/rows/${id3}`, {
      status: 429,
      body: '{"error":"rate"}'
    });
    const sleep3 = vi.fn(async () => {});
    await expect(
      writeRow(
        client3,
        keys,
        id3,
        () => ({ title: "t", text: "b", edited_at: 1, pinned: false }),
        { sleep: sleep3 }
      )
    ).rejects.toMatchObject({ code: "rate" });
    expect(mock3.calls).toHaveLength(6); // initial PUT + 5 paced retries
    expect(sleep3.mock.calls).toHaveLength(5);
    expect(sleep3.mock.calls[0]).toEqual([1000]);
  });
});

describe("deleteNote/deleteRow (§9 ver-conditioned DELETE)", () => {
  it("maps the three legal 200 bodies: idempotent, floor, rebase re-delete", async () => {
    const mock = createWriteMockFetch();
    const { client } = await makeWriteClient(mock.fetchMock);

    // 200 {} — the row was already absent: idempotent.
    const a = noteId(8);
    mock.respond("DELETE", `${BASE_URL}/rows/${a}?ver=3`, {
      status: 200,
      body: "{}"
    });
    expect(await deleteNote(client, a, 3)).toEqual({ id: a });

    // 200 {deleted:true, ver} — absent; the maxver floor is reported.
    const b = noteId(9);
    mock.respond("DELETE", `${BASE_URL}/rows/${b}?ver=3`, {
      status: 200,
      body: JSON.stringify({ id: b, ver: 9, deleted: true })
    });
    expect(await deleteNote(client, b, 3)).toEqual({ id: b, floor: 9 });

    // 200 + current ver — rebase: re-delete at the returned ver.
    const c = noteId(10);
    mock.respond("DELETE", `${BASE_URL}/rows/${c}?ver=3`, {
      status: 200,
      body: JSON.stringify({
        id: c,
        ver: 5,
        ep: 1,
        nonce: "AAAAAAAAAAAAAAAAAAAAAA==",
        ct: "AAAA"
      })
    });
    mock.respond("DELETE", `${BASE_URL}/rows/${c}?ver=5`, {
      status: 200,
      body: "{}"
    });
    expect(await deleteNote(client, c, 3)).toEqual({ id: c });
    const deletes = mock.calls.filter((call) => call.method === "DELETE");
    expect(deletes).toHaveLength(4);
    expect(deletes[3].url.endsWith(`rows/${c}?ver=5`)).toBe(true);
  });
});

describe("pushNotes (§13 roll-off at the 64-note cap)", () => {
  it("a 65th note evicts the OLDEST by edited_at; updates never evict", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const current: NoteRow[] = [];
    for (let i = 0; i < NOTES_WORKING_SET_CAP; i++) {
      current.push({
        id: noteId(i + 1),
        ver: 1,
        ep: 1,
        title: `Note ${i}`,
        text: "body",
        editedAt: 1000 + i, // noteId(1) is the OLDEST
        pinned: false
      });
    }

    // Pushing a NEW note over the cap: ver-conditioned DELETE rolls off
    // the oldest row (the DELETE floor is surfaced).
    const fresh = noteId(200);
    mock.respond("PUT", `${BASE_URL}/rows/${fresh}`, {
      status: 200,
      body: storedEnvelopeBody(fresh, 1)
    });
    const oldest = current[0];
    mock.respond("DELETE", `${BASE_URL}/rows/${oldest.id}?ver=1`, {
      status: 200,
      body: JSON.stringify({ id: oldest.id, ver: 4, deleted: true })
    });
    let result = await pushNotes(
      client,
      keys,
      [{ id: fresh, title: "New", text: "note", editedAt: 999999 }],
      { currentNotes: current, now: () => 0 }
    );
    expect(result.pushed).toHaveLength(1);
    expect(result.pushed[0]).toMatchObject({ id: fresh, ver: 1 });
    expect(result.evicted).toEqual([{ id: oldest.id, floor: 4 }]);

    // Updating an EXISTING note at cap: no eviction, edited_at = now.
    const existing = current[1];
    mock.respond("PUT", `${BASE_URL}/rows/${existing.id}`, {
      status: 200,
      body: storedEnvelopeBody(existing.id, 2)
    });
    result = await pushNotes(
      client,
      keys,
      [{ id: existing.id, title: "upd", text: "upd" }],
      { currentNotes: current, now: () => 123 }
    );
    expect(result.pushed[0]).toMatchObject({
      id: existing.id,
      ver: 2,
      editedAt: 123
    });
    expect(result.evicted).toEqual([]);
    expect(
      mock.calls.filter((call) => call.method === "DELETE")
    ).toHaveLength(1); // still just the roll-off above
    const updatePut = mock.calls
      .filter((call) => call.method === "PUT" && call.url.endsWith(existing.id))
      .map((call) => JSON.parse(call.body ?? "{}"))[0];
    const decrypted = await decryptRow(keys.kData, {
      id: existing.id,
      ver: 2,
      ep: 1,
      nonce: updatePut.nonce,
      ct: updatePut.ct
    });
    expect(decrypted.payload).toEqual({
      title: "upd",
      text: "upd",
      edited_at: 123,
      pinned: false
    });
  });

  it("generates fresh note:{uuid4} ids for new notes", () => {
    const id = newNoteId();
    expect(isNoteId(id)).toBe(true);
    expect(newNoteId()).not.toBe(id);
  });
});

describe("§9a R1 ver floor on ingest (note row)", () => {
  it("rejects a stale envelope under a fresh manifest ver, keeps the cache", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const id = noteId(11);
    const stale = await encryptRow(keys.kData, id, 3, 1, {
      title: "stale",
      text: "s",
      edited_at: 1,
      pinned: false
    });
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: configBody(1)
    });
    mock.respond("GET", `${BASE_URL}/rows`, {
      status: 200,
      body: JSON.stringify({ rows: [{ id, ver: 5, ep: 1 }] })
    });
    // The server replays the stale (ver <= cached) envelope twice.
    mock.respond("GET", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: JSON.stringify(stale)
    });
    mock.respond("GET", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: JSON.stringify(stale)
    });
    const result = await pullNotes(client, keys, {
      cachedVers: new Map([[id, 3]])
    });
    expect(result.inconsistent).toEqual([id]);
    expect(result.notes).toEqual([]);
    expect(
      mock.calls.filter(
        (call) => call.method === "GET" && call.url.endsWith(`/rows/${id}`)
      )
    ).toHaveLength(2); // drop + re-fetch once (§9a R1)
  });
});

// ------------------------------- malformed manifest entries (skip + count)

describe("pullNotes: malformed manifest entries are skipped, not fatal", () => {
  it("returns the good rows and counts the bad entries (no throw)", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    const goodA = noteId(20);
    const goodB = noteId(21);
    for (const [id, title] of [
      [goodA, "A"],
      [goodB, "B"]
    ] as const) {
      const envelope = await encryptRow(keys.kData, id, 1, 1, {
        title,
        text: "body",
        edited_at: 1,
        pinned: false
      });
      mock.respond("GET", `${BASE_URL}/rows/${id}`, {
        status: 200,
        body: JSON.stringify(envelope)
      });
    }
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: configBody(1)
    });
    mock.respond("GET", `${BASE_URL}/rows`, {
      status: 200,
      body: JSON.stringify({
        rows: [
          { id: goodA, ver: 1, ep: 1 },
          "garbage", // not an object
          { id: goodB, ver: 1, ep: 1 },
          { id: "note:not-a-uuid", ver: 1, ep: 1 }, // §6/namespace shape
          null,
          { id: goodA, ver: 0, ep: 1 } // ver < 1
        ]
      })
    });
    const result = await pullNotes(client, keys);
    expect(result.notes.map((note) => note.title)).toEqual(["A", "B"]);
    expect(result.badManifestEntries).toBe(3);
    expect(result.manifestCount).toBe(2);
  });

  it("still throws when the top-level rows is not an array (server-shape break)", async () => {
    const mock = createWriteMockFetch();
    const { client, keys } = await makeWriteClient(mock.fetchMock);
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: configBody(1)
    });
    mock.respond("GET", `${BASE_URL}/rows`, {
      status: 200,
      body: '{"rows":"nope"}'
    });
    await expect(pullNotes(client, keys)).rejects.toMatchObject({
      name: "ProtocolError"
    });
  });
});

// --------------------------- §15 refetchKeysAfterEpochMove (stale_epoch)

const TEST_PARAMS = { m_kib: 65536, t: 3, p: 1 };

/** Password-path keys (real argon2id) + a wrap factory for /config bodies. */
async function makePasswordKeys(ep = 1) {
  const password = "unit-test-password-" + bytesToHex(randomBytes(16));
  const aes1 = randomBytes(32);
  const salt = randomBytes(16);
  const kek = await deriveKekFromPassword(password, salt, TEST_PARAMS);
  const subkeys = await deriveSubkeys(aes1);
  const keys: ClockKeys = { ...subkeys, ep, kek };
  const wrapUnder = async (k: Uint8Array, inner: Uint8Array) => {
    const nonce = randomBytes(12);
    const ct = await gcmEncrypt(k, nonce, inner, utf8ToBytes("boot"));
    return bytesToBase64(concatBytes(nonce, ct));
  };
  const configFor = async (configEp: number, inner: Uint8Array) =>
    JSON.stringify({
      kdf: "argon2id",
      kdf_params: { ...TEST_PARAMS },
      salt: bytesToHex(salt),
      wrapped: await wrapUnder(kek, inner),
      ep: configEp,
      ver: 2
    });
  return { keys, aes1, kek, configFor, wrapUnder };
}

describe("refetchKeysAfterEpochMove (§9 stale_epoch recovery)", () => {
  it("re-derives from the refreshed wrap with the existing KEK when the ep moved", async () => {
    const mock = createWriteMockFetch();
    const { keys, aes1, configFor } = await makePasswordKeys(1);
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock.fetchMock
    });
    // ep moved to 2; the wrap still carries the SAME AES1 (Type B without
    // a token rotation) — re-derivable with the existing KEK.
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: await configFor(2, aes1)
    });
    const fresh = await refetchKeysAfterEpochMove(client, keys);
    expect(fresh).not.toBeNull();
    expect(fresh?.ep).toBe(2);
    expect(fresh?.authUiHex).toBe(keys.authUiHex);
    expect(bytesToHex(fresh?.kData as Uint8Array)).toBe(
      bytesToHex(keys.kData)
    );
    expect(bytesToHex(fresh?.kek as Uint8Array)).toBe(bytesToHex(keys.kek as Uint8Array));
    // The /config refetch rode the CURRENT AUTH_UI bearer.
    const configCall = mock.calls.find(
      (call) => call.method === "GET" && call.url.endsWith("/config")
    );
    expect(configCall?.headers).toMatchObject({
      Authorization: `Bearer ${keys.authUiHex}`
    });
  });

  it("returns null on an ep race, a passwordless invite, rotated tokens or a new password", async () => {
    const mock = createWriteMockFetch();
    const { keys, aes1, configFor, wrapUnder, kek } = await makePasswordKeys(1);
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock.fetchMock
    });
    // ep unchanged -> a race, not an epoch move: surface the stale_epoch.
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: await configFor(1, aes1)
    });
    expect(await refetchKeysAfterEpochMove(client, keys)).toBeNull();

    // Passwordless keys carry no KEK: cannot re-derive -> re-unlock.
    const passwordless: ClockKeys = {
      ...keys,
      kek: undefined,
      ep: 1
    };
    expect(await refetchKeysAfterEpochMove(client, passwordless)).toBeNull();

    // ep moved but AES1 was replaced (tokens rotated, §8.4/§15 Type B):
    // derived AUTH_UI != current -> null, even though ep moved.
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: await configFor(2, randomBytes(32))
    });
    expect(await refetchKeysAfterEpochMove(client, keys)).toBeNull();

    // ep moved but the wrap moved under a NEW password (§15 Type A):
    // the old KEK cannot unwrap it -> null.
    const otherKek = await deriveKekFromPassword(
      "another-password-" + bytesToHex(randomBytes(16)),
      randomBytes(16),
      TEST_PARAMS
    );
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: JSON.stringify({
        kdf: "argon2id",
        kdf_params: { ...TEST_PARAMS },
        salt: bytesToHex(randomBytes(16)),
        wrapped: await wrapUnder(otherKek, aes1),
        ep: 2,
        ver: 2
      })
    });
    expect(await refetchKeysAfterEpochMove(client, keys)).toBeNull();
    expect(kek.length).toBe(32); // KEK still held by the caller (RAM)
  });

  it("writeRow retries successfully through the hook after a 400 stale_epoch", async () => {
    const mock = createWriteMockFetch();
    const { keys, aes1, configFor } = await makePasswordKeys(1);
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock.fetchMock
    });
    const id = noteId(30);
    const payload: NotePayload = {
      title: "t",
      text: "b",
      edited_at: 1,
      pinned: false
    };
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 400,
      body: '{"error":"stale_epoch"}'
    });
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: await configFor(2, aes1)
    });
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 200,
      body: storedEnvelopeBody(id, 1, 2)
    });
    const refetchKeys = vi.fn(() => refetchKeysAfterEpochMove(client, keys));
    const result = await writeRow(client, keys, id, () => payload, {
      refetchKeys
    });
    expect(refetchKeys).toHaveBeenCalledTimes(1);
    expect(result).toMatchObject({ id, ver: 1, ep: 2 });
    const retry = JSON.parse(mock.calls[2].body ?? "{}");
    expect(retry.ver).toBe(1); // same ver, fresh nonce, new ep
    expect(retry.ep).toBe(2);
    // AES1 was unchanged, so the retry decrypts under the same K_data.
    const decrypted = await decryptRow(keys.kData, {
      id,
      ver: retry.ver,
      ep: retry.ep,
      nonce: retry.nonce,
      ct: retry.ct
    });
    expect(decrypted.payload).toEqual(payload);
  });

  it("writeRow surfaces re-unlock when the hook returns null (rotated tokens)", async () => {
    const mock = createWriteMockFetch();
    const { keys, configFor } = await makePasswordKeys(1);
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: keys.authUiHex,
      fetchImpl: mock.fetchMock
    });
    const id = noteId(31);
    const payload: NotePayload = {
      title: "t",
      text: "b",
      edited_at: 1,
      pinned: false
    };
    mock.respond("PUT", `${BASE_URL}/rows/${id}`, {
      status: 400,
      body: '{"error":"stale_epoch"}'
    });
    // ep moved to 2 under a NEW AES1: AUTH_UI rotated -> the hook
    // returns null -> writeRow surfaces "re-unlock required" (§15 Type B).
    mock.respond("GET", `${BASE_URL}/config`, {
      status: 200,
      body: await configFor(2, randomBytes(32))
    });
    const refetchKeys = vi.fn(() => refetchKeysAfterEpochMove(client, keys));
    await expect(
      writeRow(client, keys, id, () => payload, { refetchKeys })
    ).rejects.toMatchObject({
      code: "stale_epoch",
      message: /re-unlock required/
    });
    expect(refetchKeys).toHaveBeenCalledTimes(1);
    // Exactly one PUT attempt: the retry never re-sent the stale ep.
    expect(mock.calls.filter((call) => call.method === "PUT")).toHaveLength(1);
  });
});
