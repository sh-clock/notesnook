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
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  concatBytes,
  decryptRow,
  deriveKekFromPassword,
  deriveSubkeys,
  encryptRow,
  gcmDecrypt,
  gcmEncrypt,
  hexToBytes,
  hkdf,
  parseInvite,
  randomBytes,
  rowAad,
  unlockInvite,
  utf8ToBytes
} from "../src/index.js";

// ------------------------------------------------------- HKDF (RFC 5869)

describe("hkdf (RFC 5869 SHA-256 vectors)", () => {
  it("matches test case 1 (salt + info present)", async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = hexToBytes("000102030405060708090a0b0c");
    const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
    const okm = await hkdf(ikm, info, 42, salt);
    expect(bytesToHex(okm)).toBe(
      "3cb25f25faacd57a90434f64d0362f2a" +
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
        "34007208d5b887185865"
    );
  });

  it("matches test case 3 (zero-length salt and info)", async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const okm = await hkdf(ikm, new Uint8Array(0), 42);
    expect(bytesToHex(okm)).toBe(
      "8da4e775a563c18f715f802a063c5a31" +
        "b8a11f5c5ee1879ec3454e5f3c738d2d" +
        "9d201395faa4b61a96c8"
    );
  });
});

// ---------------------------------------------------------- AES-256-GCM

describe("AES-256-GCM", () => {
  it("round-trips a sealed message", async () => {
    const key = randomBytes(32);
    const nonce = randomBytes(12);
    const aad = utf8ToBytes("boot");
    const ct = await gcmEncrypt(key, nonce, utf8ToBytes("payload"), aad);
    expect(ct.length).toBe(7 + 16); // ct || 16B tag
    expect(bytesToUtf8(await gcmDecrypt(key, nonce, ct, aad))).toBe("payload");
  });

  it("rejects a tampered ciphertext", async () => {
    const key = randomBytes(32);
    const nonce = randomBytes(12);
    const aad = utf8ToBytes("aad");
    const ct = await gcmEncrypt(key, nonce, utf8ToBytes("payload"), aad);
    ct[0] ^= 1;
    await expect(gcmDecrypt(key, nonce, ct, aad)).rejects.toMatchObject({
      code: "gcm_auth_failed"
    });
  });

  it("rejects a tampered AAD", async () => {
    const key = randomBytes(32);
    const nonce = randomBytes(12);
    const ct = await gcmEncrypt(
      key,
      nonce,
      utf8ToBytes("payload"),
      utf8ToBytes("aad-1")
    );
    await expect(
      gcmDecrypt(key, nonce, ct, utf8ToBytes("aad-2"))
    ).rejects.toMatchObject({ code: "gcm_auth_failed" });
  });

  it("rejects a wrong key length and a wrong nonce length", async () => {
    await expect(
      gcmEncrypt(
        randomBytes(31),
        randomBytes(12),
        new Uint8Array(0),
        new Uint8Array(0)
      )
    ).rejects.toMatchObject({ code: "key_invalid" });
    await expect(
      gcmEncrypt(
        randomBytes(32),
        randomBytes(11),
        new Uint8Array(0),
        new Uint8Array(0)
      )
    ).rejects.toMatchObject({ code: "nonce_invalid" });
  });
});

// --------------------------------------------------- row AAD (§6, byte-exact)

describe("rowAad (§6: u8(len) || id || u32be(ver) || u32be(ep))", () => {
  it("is byte-exact for a note row", () => {
    expect(bytesToHex(rowAad("a", 1, 1))).toBe("01610000000100000001");
  });

  it("is byte-exact for a long id and big-endian ver/ep", () => {
    const id = "note:123e4567-e89b-42d3-a456-426614174000";
    const idBytes = utf8ToBytes(id);
    const expected = new Uint8Array(1 + idBytes.length + 8);
    expected[0] = idBytes.length;
    expected.set(idBytes, 1);
    const view = new DataView(expected.buffer);
    view.setUint32(1 + idBytes.length, 0x01020304, false);
    view.setUint32(5 + idBytes.length, 0x0a0b0c0d, false);
    expect(bytesToHex(rowAad(id, 0x01020304, 0x0a0b0c0d))).toBe(
      bytesToHex(expected)
    );
  });

  it("rejects empty, over-long and non-u32 inputs", () => {
    expect(() => rowAad("", 1, 1)).toThrow();
    expect(() => rowAad("x".repeat(256), 1, 1)).toThrow();
    expect(() => rowAad("a", 0x100000000, 1)).toThrow();
    expect(() => rowAad("a", 1.5, 1)).toThrow();
    expect(() => rowAad("a", 1, -1)).toThrow();
  });
});

// ----------------------------------------------------- row envelopes (§6)

describe("row envelopes", () => {
  it("encryptRow/decryptRow round-trip", async () => {
    const { kData } = await deriveSubkeys(randomBytes(32));
    const payload = { title: "t", text: "b", edited_at: 5, pinned: true };
    const envelope = await encryptRow(
      kData,
      "note:aaaaaaaa-0000-4000-8000-000000000000",
      3,
      2,
      payload
    );
    const row = await decryptRow(kData, envelope);
    expect(row.id).toBe(envelope.id);
    expect(row.ver).toBe(3);
    expect(row.ep).toBe(2);
    expect(row.payload).toEqual(payload);
  });

  it("binds ver/ep into the AAD (wrong ep fails)", async () => {
    const { kData } = await deriveSubkeys(randomBytes(32));
    const envelope = await encryptRow(
      kData,
      "note:aaaaaaaa-0000-4000-8000-000000000000",
      1,
      1,
      {}
    );
    await expect(
      decryptRow(kData, { ...envelope, ep: 2 })
    ).rejects.toMatchObject({
      code: "gcm_auth_failed"
    });
    await expect(
      decryptRow(kData, { ...envelope, ver: 2 })
    ).rejects.toMatchObject({
      code: "gcm_auth_failed"
    });
  });

  it("rejects oversized payloads (§2 ROW_CT_MAX)", async () => {
    const { kData } = await deriveSubkeys(randomBytes(32));
    await expect(
      encryptRow(kData, "note:aaaaaaaa-0000-4000-8000-000000000000", 1, 1, {
        text: "x".repeat(70000)
      })
    ).rejects.toMatchObject({ code: "row_invalid" });
  });
});

// ------------------------------------------------------ encoding helpers

describe("encoding helpers", () => {
  it("base64 round-trips all padding cases", () => {
    for (const length of [0, 1, 2, 3, 59, 60, 61]) {
      const bytes = randomBytes(length);
      expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
    }
  });

  it("base64 rejects malformed input", () => {
    expect(() => base64ToBytes("a")).toThrow();
    expect(() => base64ToBytes("====")).toThrow();
    expect(() => base64ToBytes("abc!")).toThrow();
  });

  it("hex round-trips and rejects malformed input", () => {
    const bytes = randomBytes(16);
    expect(hexToBytes(bytesToHex(bytes))).toEqual(bytes);
    expect(() => hexToBytes("abc")).toThrow();
    expect(() => hexToBytes("zz")).toThrow();
  });

  it("concatBytes concatenates", () => {
    expect(
      bytesToHex(concatBytes(new Uint8Array([1]), new Uint8Array([2, 3])))
    ).toBe("010203");
  });
});

// ------------------------------------------- invite parse + unlock (§8.6)

const TEST_PARAMS = { m_kib: 65536, t: 3, p: 1 };

async function makePasswordInvite() {
  const password = "unit-test-password-" + bytesToHex(randomBytes(16));
  const aes1 = randomBytes(32);
  const salt = randomBytes(16);
  const kek = await deriveKekFromPassword(password, salt, TEST_PARAMS);
  const nonce = randomBytes(12);
  const ct = await gcmEncrypt(kek, nonce, aes1, utf8ToBytes("boot"));
  const wrapped = concatBytes(nonce, ct);
  const subkeys = await deriveSubkeys(aes1);
  const invite = {
    v: 1,
    ep: 1,
    kdf: "argon2id",
    kdf_params: { ...TEST_PARAMS },
    salt: bytesToHex(salt),
    wrapped: bytesToBase64(wrapped),
    auth_ui: subkeys.authUiHex
  };
  return { password, aes1, salt, kek, invite, subkeys };
}

describe("parseInvite (§8.6, §9a R4)", () => {
  it("parses a password invite from JSON text", async () => {
    const { invite } = await makePasswordInvite();
    const parsed = parseInvite(JSON.stringify(invite));
    expect(parsed.passwordless).toBe(false);
    expect(parsed.ep).toBe(1);
    expect(parsed.kdf).toBe("argon2id");
    expect(parsed.salt?.length).toBe(16);
    expect(parsed.wrapped?.length).toBe(60);
    expect(parsed.authUiHex).toBe(invite.auth_ui);
  });

  it("rejects ep=0 (R4: ep=0 is never valid)", async () => {
    const { invite } = await makePasswordInvite();
    expect(() => parseInvite({ ...invite, ep: 0 })).toThrow(/ep/);
  });

  it("rejects bad auth_ui, wrong version, bad salt, bad wrapped", async () => {
    const { invite } = await makePasswordInvite();
    expect(() =>
      parseInvite({ ...invite, auth_ui: "ABCD".repeat(16) })
    ).toThrow();
    expect(() => parseInvite({ ...invite, auth_ui: "abc" })).toThrow();
    expect(() => parseInvite({ ...invite, v: 2 })).toThrow();
    expect(() => parseInvite({ ...invite, salt: "00ff" })).toThrow();
    expect(() =>
      parseInvite({ ...invite, wrapped: bytesToBase64(randomBytes(59)) })
    ).toThrow();
    expect(() => parseInvite({ ...invite, kdf_params: undefined })).toThrow();
    expect(() => parseInvite("not json")).toThrow();
  });

  it("parses the passwordless variant", () => {
    const aes1 = randomBytes(32);
    const invite = {
      v: 1,
      ep: 7,
      aes1: bytesToBase64(aes1),
      auth_ui: bytesToHex(randomBytes(32))
    };
    const parsed = parseInvite(invite);
    expect(parsed.passwordless).toBe(true);
    expect(parsed.aes1).toEqual(aes1);
    expect(parsed.ep).toBe(7);
  });
});

describe("unlockInvite (§8.6 first-unlock path)", () => {
  it("unlocks a password invite and derives matching phone keys", async () => {
    const { password, invite, subkeys } = await makePasswordInvite();
    const keys = await unlockInvite(parseInvite(invite), password);
    expect(bytesToHex(keys.kData)).toBe(bytesToHex(subkeys.kData));
    expect(bytesToHex(keys.kC2u)).toBe(bytesToHex(subkeys.kC2u));
    expect(keys.authUiHex).toBe(subkeys.authUiHex);
    expect(keys.ep).toBe(1);
  });

  it("rejects a wrong password (GCM auth failure on the wrap)", async () => {
    const { invite } = await makePasswordInvite();
    await expect(
      unlockInvite(parseInvite(invite), "wrong-password-" + "x".repeat(40))
    ).rejects.toMatchObject({ code: "wrong_password" });
  });

  it("rejects a password shorter than 40 chars (§2)", async () => {
    const { invite } = await makePasswordInvite();
    await expect(
      unlockInvite(parseInvite(invite), "x".repeat(39))
    ).rejects.toMatchObject({ code: "password_too_short" });
    await expect(unlockInvite(parseInvite(invite))).rejects.toMatchObject({
      code: "password_required"
    });
  });

  it("rejects pbkdf2 invites as legacy read-compat (§2 KDF_LEGACY)", async () => {
    const { invite } = await makePasswordInvite();
    const legacy = parseInvite({ ...invite, kdf: "pbkdf2" });
    await expect(unlockInvite(legacy, "x".repeat(40))).rejects.toMatchObject({
      code: "kdf_unsupported"
    });
  });

  it("detects an AUTH_UI cross-check failure (§8.6)", async () => {
    const { password, invite } = await makePasswordInvite();
    const tampered = parseInvite({
      ...invite,
      auth_ui: bytesToHex(randomBytes(32))
    });
    await expect(unlockInvite(tampered, password)).rejects.toMatchObject({
      code: "auth_ui_mismatch"
    });
  });

  it("unlocks a passwordless invite and refuses a password", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const invite = parseInvite({
      v: 1,
      ep: 2,
      aes1: bytesToBase64(aes1),
      auth_ui: subkeys.authUiHex
    });
    const keys = await unlockInvite(invite);
    expect(bytesToHex(keys.kData)).toBe(bytesToHex(subkeys.kData));
    expect(keys.ep).toBe(2);
    await expect(unlockInvite(invite, "x".repeat(40))).rejects.toMatchObject({
      code: "invite_invalid"
    });
  });

  it("accepts an injected argon2id (RN swap-in path)", async () => {
    const { password, invite, subkeys } = await makePasswordInvite();
    const parsed = parseInvite(invite);
    const kek = await deriveKekFromPassword(
      password,
      parsed.salt as Uint8Array,
      TEST_PARAMS
    );
    const keys = await unlockInvite(parsed, password, {
      argon2id: async () => kek
    });
    expect(keys.authUiHex).toBe(subkeys.authUiHex);
  });

  it("keeps the KEK on password keys only (RAM-only, for §15 re-derivation)", async () => {
    const { password, invite, kek } = await makePasswordInvite();
    const keys = await unlockInvite(parseInvite(invite), password);
    expect(keys.kek).toBeDefined();
    expect(bytesToHex(keys.kek as Uint8Array)).toBe(bytesToHex(kek));
    // Passwordless keys cannot re-derive after an epoch move — no KEK.
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const passwordless = await unlockInvite(
      parseInvite({
        v: 1,
        ep: 2,
        aes1: bytesToBase64(aes1),
        auth_ui: subkeys.authUiHex
      })
    );
    expect(passwordless.kek).toBeUndefined();
  });
});
