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
 * Clock sync debug screen (clock protocol v5.1, read-only v1).
 *
 * Debug-grade UI: paste an invite, unlock phone-class keys and pull the
 * note: working set from a clock server. Keys live in React state (RAM)
 * only — the invite, password and derived keys are never written to
 * SettingsService, the database or the filesystem.
 */

import {
  ClockClient,
  type ClockKeys,
  ClockSyncError,
  type NoteRow,
  parseInvite,
  pullNotes,
  unlockInvite
} from "@notesnook/clock-sync";
import { useThemeColors } from "@notesnook/theme";
import React, { useState } from "react";
import { ScrollView, View } from "react-native";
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
      const client = new ClockClient({
        baseUrl: (serverUrl || "").trim().replace(/\/+$/, ""),
        authUiHex: keys.authUiHex
      });
      const result = await pullNotes(client, keys);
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

      <View style={{ gap: DefaultAppStyles.GAP_VERTICAL }}>
        {notes.map((note) => (
          <View key={note.id}>
            <Paragraph size={13}>
              {note.pinned ? "[pinned] " : ""}
              {note.title || note.id}
            </Paragraph>
            <Paragraph size={11} color={colors.primary.icon}>
              {`edited ${new Date(note.editedAt * 1000).toLocaleString()} · v${note.ver}`}
            </Paragraph>
          </View>
        ))}
      </View>
    </ScrollView>
  );
}
