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

import { describe, expect, it } from "vitest";
import {
  bytesToBase64,
  bytesToHex,
  ClockClient,
  type ClockKeys,
  deriveSubkeys,
  encryptRow,
  isNoteId,
  NOTE_NAMESPACE,
  NOTES_WORKING_SET_CAP,
  noteFromRow,
  pullNotes,
  randomBytes,
  type RowManifestEntry,
  validateNotePayload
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
