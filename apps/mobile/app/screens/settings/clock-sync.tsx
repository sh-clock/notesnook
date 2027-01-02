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
 * Clock sync debug screen (clock protocol v5.1, v2 write path).
 *
 * Debug-grade UI: paste an invite, unlock phone-class keys, pull the
 * note: working set, then EDIT notes (title + body), save them via
 * pushNotes (§9 PUT with silent rebase / stale_epoch / 429 pacing) and
 * delete them via deleteNote (§9 ver-conditioned DELETE). Saving a 65th
 * note rolls off the oldest row (§13). Keys live in React state (RAM)
 * only — the invite, password and derived keys are never written to
 * SettingsService, the database or the filesystem. On stale_epoch the
 * write path re-unlocks from the RAM-held invite once (§15 Type B).
 */

import {
  ClockClient,
  type ClockKeys,
  ClockSyncError,
  deleteNote,
  type NoteRow,
  parseInvite,
  pullNotes,
  pushNotes,
  unlockInvite
} from "@notesnook/clock-sync";
import { useThemeColors } from "@notesnook/theme";
import React, { useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Button } from "../../components/ui/button";
import Input from "../../components/ui/input";
import { Notice } from "../../components/ui/notice";
import Paragraph from "../../components/ui/typography/paragraph";
import { DefaultAppStyles } from "../../utils/styles";

type SyncStatus = {
  ep: number;
  lastSync: string;
  noteCount: number;
};

/** Editor state: `id` undefined means a brand-new note. */
type EditState = {
  id?: string;
  title: string;
  text: string;
};

function errorText(error: unknown): string {
  if (error instanceof ClockSyncError)
    return `${error.code}: ${error.message}`;
  return error instanceof Error ? error.message : String(error);
}

export function ClockSyncDebug() {
  const { colors } = useThemeColors();
  const [serverUrl, setServerUrl] = useState<string>();
  const [inviteText, setInviteText] = useState<string>();
  const [password, setPassword] = useState<string>();
  const [keys, setKeys] = useState<ClockKeys>();
  const [status, setStatus] = useState<SyncStatus>();
  const [notes, setNotes] = useState<NoteRow[]>([]);
  const [error, setError] = useState<string>();
  const [unlocking, setUnlocking] = useState(false);
  const [pulling, setPulling] = useState(false);
  const [editing, setEditing] = useState<EditState>();
  const [saving, setSaving] = useState(false);
  const [deletingId, setDeletingId] = useState<string>();
  const [writeStatus, setWriteStatus] = useState<string>();

  const makeClient = (): ClockClient =>
    new ClockClient({
      baseUrl: (serverUrl || "").trim().replace(/\/+$/, ""),
      authUiHex: keys?.authUiHex ?? ""
    });

  /**
   * §9 stale_epoch hook: re-unlock from the RAM-held invite and upgrade
   * the screen's keys (still RAM-only). A stale invite re-surfaces the
   * error — the user needs a fresh invite (§8.6/§15 Type B).
   */
  const refetchKeys = async (): Promise<ClockKeys | null> => {
    if (!inviteText || !keys) return null;
    const invite = parseInvite(inviteText.trim());
    const fresh = await unlockInvite(
      invite,
      password && password.length > 0 ? password : undefined
    );
    setKeys(fresh);
    return fresh;
  };

  const onUnlock = async () => {
    setError(undefined);
    setUnlocking(true);
    try {
      const invite = parseInvite((inviteText || "").trim());
      const unlockedKeys = await unlockInvite(
        invite,
        password && password.length > 0 ? password : undefined
      );
      setKeys(unlockedKeys);
      setStatus(undefined);
      setNotes([]);
      setEditing(undefined);
      setWriteStatus(undefined);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setUnlocking(false);
    }
  };

  const onPull = async () => {
    if (!keys) return;
    setError(undefined);
    setPulling(true);
    try {
      const result = await pullNotes(makeClient(), keys);
      setNotes(result.notes);
      setStatus({
        ep: result.configEp,
        lastSync: new Date().toLocaleString(),
        noteCount: result.notes.length
      });
      if (result.epochMoved || result.undecryptable.length > 0) {
        setError(
          `epoch moved: ${result.epochMoved}, undecryptable rows: ` +
            `${result.undecryptable.length} (§9a R3: kept on server)`
        );
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      setPulling(false);
    }
  };

  const onSaveNote = async () => {
    if (!keys || !editing) return;
    setError(undefined);
    setSaving(true);
    try {
      // Save = pushNotes with edited_at = now; a 65th note rolls off the
      // oldest row by edited_at via a ver-conditioned DELETE (§13).
      const result = await pushNotes(makeClient(), keys, [
        {
          id: editing.id,
          title: editing.title,
          text: editing.text
        }
      ], {
        currentNotes: notes,
        refetchKeys: inviteText ? refetchKeys : undefined
      });
      const saved = result.pushed[0];
      const evictedIds = new Set(result.evicted.map((note) => note.id));
      const nextNotes = notes
        .filter((note) => !evictedIds.has(note.id) && note.id !== saved.id)
        .concat([
          {
            id: saved.id,
            ver: saved.ver,
            ep: saved.ep,
            title: saved.title,
            text: saved.text,
            editedAt: saved.editedAt,
            pinned: saved.pinned
          }
        ])
        .sort((a, b) => b.editedAt - a.editedAt);
      setNotes(nextNotes);
      setStatus((previous) =>
        previous
          ? { ...previous, noteCount: nextNotes.length }
          : previous
      );
      setWriteStatus(
        `PUT ${saved.id} ok (v${saved.ver})` +
          (result.evicted.length > 0
            ? `; evicted ${result.evicted
                .map((note) => note.id)
                .join(", ")} (§13 roll-off)`
            : "")
      );
      setEditing(undefined);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setSaving(false);
    }
  };

  const onDeleteNote = async (note: NoteRow) => {
    if (!keys) return;
    setError(undefined);
    setDeletingId(note.id);
    try {
      const result = await deleteNote(makeClient(), note.id, note.ver);
      setNotes((current) => current.filter((item) => item.id !== note.id));
      setWriteStatus(
        `DELETE ${note.id} ok` +
          (result.floor !== undefined
            ? ` (already absent, maxver floor v${result.floor})`
            : "")
      );
      if (editing?.id === note.id) setEditing(undefined);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setDeletingId(undefined);
    }
  };

  return (
    <ScrollView
      style={{
        flex: 1
      }}
      contentContainerStyle={{
        paddingHorizontal: DefaultAppStyles.GAP,
        paddingVertical: DefaultAppStyles.GAP_VERTICAL,
        gap: 12
      }}
    >
      <Notice
        text="Debug tool. Keys are kept in RAM only; invite and password are never persisted."
        type="alert"
      />

      <Input
        placeholder="Server URL e.g. https://clock.example.com"
        autoCapitalize="none"
        autoCorrect={false}
        keyboardType="url"
        value={serverUrl}
        onChangeText={setServerUrl}
      />
      <Input
        placeholder="Invite JSON (paste)"
        autoCapitalize="none"
        autoCorrect={false}
        multiline
        value={inviteText}
        onChangeText={setInviteText}
      />
      <Input
        placeholder="Password (empty for passwordless invites)"
        secureTextEntry
        value={password}
        onChangeText={setPassword}
      />
      <Button
        title="Unlock"
        type="secondary"
        width="100%"
        loading={unlocking}
        onPress={onUnlock}
      />

      {keys ? (
        <Paragraph size={12}>
          {`Unlocked. ep=${keys.ep}, AUTH_UI=${keys.authUiHex.slice(0, 8)}…`}
        </Paragraph>
      ) : null}

      {status ? (
        <Paragraph size={12}>
          {`ep=${status.ep}, last sync=${status.lastSync}, notes=${status.noteCount}`}
        </Paragraph>
      ) : null}

      {error ? (
        <Paragraph color={colors.error.paragraph} size={12}>
          {error}
        </Paragraph>
      ) : null}

      <Button
        title="Pull notes"
        type="secondary"
        width="100%"
        disabled={!keys}
        loading={pulling}
        onPress={onPull}
      />

      {writeStatus ? (
        <Paragraph size={12} color={colors.primary.icon}>
          {writeStatus}
        </Paragraph>
      ) : null}

      {editing ? (
        <View style={{ gap: DefaultAppStyles.GAP_VERTICAL }}>
          <Input
            placeholder={editing.id ? "Title (edit)" : "Title (new note)"}
            value={editing.title}
            onChangeText={(title) => setEditing({ ...editing, title })}
          />
          <Input
            placeholder="Body"
            multiline
            value={editing.text}
            onChangeText={(text) => setEditing({ ...editing, text })}
          />
          <Button
            title={`Save${editing.id ? "" : " (new note)"}`}
            type="secondary"
            width="100%"
            loading={saving}
            onPress={onSaveNote}
          />
          <Button
            title="Cancel"
            type="secondary"
            width="100%"
            disabled={saving}
            onPress={() => setEditing(undefined)}
          />
        </View>
      ) : (
        <Button
          title="New note"
          type="secondary"
          width="100%"
          disabled={!keys}
          onPress={() => setEditing({ title: "", text: "" })}
        />
      )}

      <View style={{ gap: DefaultAppStyles.GAP_VERTICAL }}>
        {notes.map((note) => (
          <View key={note.id} style={{ gap: 4 }}>
            <Pressable
              disabled={!keys}
              onPress={() =>
                setEditing({
                  id: note.id,
                  title: note.title,
                  text: note.text
                })
              }
            >
              <Paragraph size={13}>
                {note.pinned ? "[pinned] " : ""}
                {note.title || note.id}
              </Paragraph>
              <Paragraph size={11} color={colors.primary.icon}>
                {`edited ${new Date(note.editedAt * 1000).toLocaleString()} · v${note.ver} · tap to edit`}
              </Paragraph>
            </Pressable>
            <Button
              title="Delete"
              type="secondary"
              width="100%"
              disabled={!keys}
              loading={deletingId === note.id}
              onPress={() => onDeleteNote(note)}
            />
          </View>
        ))}
      </View>
    </ScrollView>
  );
}
