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
 * v1 scope (honest): READ-ONLY. The §9 PUT surface exists but this package
 * does not write notes, and it does NOT touch Notesnook's internal
 * database — pullNotes() returns a typed list and that is where v1 stops.
 * Wiring it into the mobile note editor / import pipeline is wave-6 work.
 */

import { ClockSyncError, type ClockKeys, type DecryptedRow } from "./crypto.js";
import { ClockClient, pullRows } from "./client.js";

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
  const noteEntries = manifest.filter((entry) => isNoteId(entry.id));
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
    configEp: config.ep,
    keysEp: keys.ep,
    epochMoved: config.ep !== keys.ep
  };
}
