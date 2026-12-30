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
 * RN WebCrypto bridge contract (wave 6).
 *
 * apps/mobile installs globalThis.crypto.subtle from
 * react-native-quick-crypto (see apps/mobile/app/services/clock-sync/
 * crypto-bridge.ts). These tests pin the EXACT surface the package uses:
 * they replace globalThis.crypto with a minimal mock whose crypto object
 * has ONLY getRandomValues and subtle, record every property/method the
 * package touches through recording proxies, and run the full unlock ->
 * pullNotes flow against it.
 *
 * If a future change starts using any WebCrypto API outside this set
 * (e.g. subtle.digest, generateKey, randomUUID, exportKey), these tests
 * fail — the RN bridge must be extended first, deliberately.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  bytesToBase64,
  bytesToHex,
  ClockClient,
  type ClockKeys,
  decryptRow,
  deriveSubkeys,
  encryptRow,
  NOTE_NAMESPACE,
  parseInvite,
  pullNotes,
  randomBytes,
  type RowManifestEntry,
  unlockInvite,
  utf8ToBytes,
  type Argon2Params
} from "../src/index.js";

const realCrypto: Crypto = globalThis.crypto;

/** Property/method accesses recorded on the mock crypto object. */
let cryptoTouches: string[] = [];
/** subtle method invocations (method name + args), in call order. */
let subtleCalls: { method: string; args: unknown[] }[] = [];

function isBufferSource(value: unknown): boolean {
  return (
    value instanceof ArrayBuffer ||
    (ArrayBuffer.isView(value) && !(value instanceof DataView))
  );
}

function installMockCrypto(): void {
  cryptoTouches = [];
  subtleCalls = [];
  const realSubtle = realCrypto.subtle;
  const recordedSubtle: SubtleCrypto = new Proxy({} as SubtleCrypto, {
    get(_target, property) {
      cryptoTouches.push(`subtle.${String(property)}`);
      const value = Reflect.get(
        realSubtle as unknown as Record<string | symbol, unknown>,
        property,
        realSubtle
      );
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        subtleCalls.push({ method: String(property), args });
        return (value as (...a: unknown[]) => unknown).apply(
          realSubtle,
          args
        );
      };
    }
  });
  const mockCrypto = {
    getRandomValues: <T extends ArrayBufferView>(array: T): T => {
      cryptoTouches.push("getRandomValues");
      return realCrypto.getRandomValues(array);
    },
    subtle: recordedSubtle
  };
  Object.defineProperty(globalThis, "crypto", {
    value: mockCrypto,
    configurable: true,
    writable: true
  });
}

beforeEach(installMockCrypto);
afterEach(() => {
  Object.defineProperty(globalThis, "crypto", {
    value: realCrypto,
    configurable: true,
    writable: true
  });
});

const BASE_URL = "https://clock.test";

function noteId(index: number): string {
  return (
    NOTE_NAMESPACE +
    index.toString(16).padStart(8, "0") +
    "-0000-4000-8000-000000000000"
  );
}

/** Fast deterministic argon2id stand-in (the KDF is injectable, §2). */
const fakeArgon2id = async (
  password: Uint8Array,
  salt: Uint8Array,
  _params: Argon2Params
): Promise<Uint8Array> => {
  const key = await realCrypto.subtle.importKey(
    "raw",
    password as unknown as BufferSource,
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await realCrypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt as unknown as BufferSource,
      info: utf8ToBytes("test-kek") as unknown as BufferSource
    },
    key,
    256
  );
  return new Uint8Array(bits);
};

describe("bridge contract: crypto surface (mock WebCrypto)", () => {
  it("touches ONLY {getRandomValues, subtle} on crypto", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const keys: ClockKeys = { ...subkeys, ep: 1 };
    await encryptRow(keys.kData, noteId(1), 1, 1, {
      title: "t",
      text: "b",
      edited_at: 1,
      pinned: false
    });
    // Every distinct crypto-level property the package touched:
    const topLevel = cryptoTouches.filter((t) => !t.startsWith("subtle."));
    expect([...new Set(topLevel)]).toEqual(["getRandomValues"]);
  });

  it("touches ONLY {importKey, deriveBits, encrypt, decrypt} on subtle", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const keys: ClockKeys = { ...subkeys, ep: 1 };
    const envelope = await encryptRow(keys.kData, noteId(1), 1, 1, {
      title: "t",
      text: "b",
      edited_at: 1,
      pinned: false
    });
    await decryptRow(keys.kData, envelope);
    expect([...new Set(subtleCalls.map((c) => c.method))]).toEqual([
      "importKey",
      "deriveBits",
      "encrypt",
      "decrypt"
    ]);
  });

  it("calls subtle with only the documented argument shapes", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const keys: ClockKeys = { ...subkeys, ep: 1 };
    const envelope = await encryptRow(keys.kData, noteId(1), 1, 1, {
      title: "t",
      text: "b",
      edited_at: 1,
      pinned: false
    });
    await decryptRow(keys.kData, envelope);

    for (const call of subtleCalls) {
      if (call.method === "importKey") {
        const [format, keyData, algorithm, extractable, usages] =
          call.args as [string, BufferSource, string, boolean, string[]];
        expect(format).toBe("raw");
        expect(isBufferSource(keyData)).toBe(true);
        expect(extractable).toBe(false);
        expect(Array.isArray(usages)).toBe(true);
        expect(["HKDF", "AES-GCM"]).toContain(algorithm);
        expect(
          algorithm === "HKDF"
            ? usages.includes("deriveBits")
            : usages.includes("encrypt") && usages.includes("decrypt")
        ).toBe(true);
      } else if (call.method === "deriveBits") {
        const [algorithm, , length] = call.args as [
          HkdfParams,
          CryptoKey,
          number
        ];
        expect(algorithm).toMatchObject({ name: "HKDF", hash: "SHA-256" });
        expect(isBufferSource(algorithm.salt)).toBe(true);
        expect(isBufferSource(algorithm.info)).toBe(true);
        expect(typeof length).toBe("number");
        expect(length % 8).toBe(0);
      } else {
        // encrypt / decrypt
        const [algorithm, , data] = call.args as [
          AesGcmParams,
          CryptoKey,
          BufferSource
        ];
        expect(algorithm).toMatchObject({ name: "AES-GCM", tagLength: 128 });
        expect(isBufferSource(algorithm.iv)).toBe(true);
        expect(isBufferSource(algorithm.additionalData)).toBe(true);
        expect(isBufferSource(data)).toBe(true);
      }
    }
  });
});

describe("bridge contract: unlock + pullNotes e2e (mock WebCrypto)", () => {
  it("unlocks a password invite (injectable argon2id) through the mock", async () => {
    // Build the invite with the real crypto (server side), then unlock
    // through the mock (phone side).
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const password = "bridge-contract-password-" + bytesToHex(randomBytes(8));
    const kek = await fakeArgon2id(
      utf8ToBytes(password),
      utf8ToBytes("0123456789abcdef"),
      { m_kib: 65536, t: 3, p: 1 }
    );
    const nonce = randomBytes(12);
    const sealed = await realCrypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce as unknown as BufferSource,
        additionalData: utf8ToBytes("boot") as unknown as BufferSource
      },
      await realCrypto.subtle.importKey(
        "raw",
        kek as unknown as BufferSource,
        "AES-GCM",
        false,
        ["encrypt"]
      ),
      aes1 as unknown as BufferSource
    );
    const invite = JSON.stringify({
      v: 1,
      ep: 7,
      kdf: "argon2id",
      kdf_params: { m_kib: 65536, t: 3, p: 1 },
      salt: bytesToHex(utf8ToBytes("0123456789abcdef")),
      wrapped: bytesToBase64(
        new Uint8Array([...nonce, ...new Uint8Array(sealed)])
      ),
      auth_ui: subkeys.authUiHex
    });

    const keys = await unlockInvite(
      parseInvite(invite),
      password,
      // The invite was wrapped with fakeArgon2id, so unlock must use it too.
      { argon2id: fakeArgon2id }
    );
    expect(keys.ep).toBe(7);
    expect(keys.authUiHex).toBe(subkeys.authUiHex);
    expect(bytesToHex(keys.kData)).toBe(bytesToHex(subkeys.kData));
  });

  it("runs the full pullNotes flow through the mock", async () => {
    const aes1 = randomBytes(32);
    const subkeys = await deriveSubkeys(aes1);
    const keys: ClockKeys = { ...subkeys, ep: 1 };
    const client = new ClockClient({
      baseUrl: BASE_URL,
      authUiHex: subkeys.authUiHex,
      fetchImpl: (async (input: unknown) => {
        const url = String(input);
        if (url === `${BASE_URL}/config`)
          return new Response(
            JSON.stringify({
              kdf: "argon2id",
              kdf_params: { m_kib: 65536, t: 3, p: 1 },
              salt: bytesToHex(randomBytes(16)),
              wrapped: bytesToBase64(randomBytes(60)),
              ep: 1,
              ver: 1
            }),
            { status: 200 }
          );
        if (url === `${BASE_URL}/rows`) {
          const manifest: RowManifestEntry[] = [
            { id: noteId(1), ver: 1, ep: 1 },
            { id: noteId(2), ver: 1, ep: 1 },
            { id: "cal:20260101", ver: 1, ep: 1 }
          ];
          return new Response(JSON.stringify({ rows: manifest }), {
            status: 200
          });
        }
        const id = url.slice(`${BASE_URL}/rows/`.length);
        const envelope = await encryptRow(keys.kData, id, 1, 1, {
          title: `Note ${id}`,
          text: "body",
          edited_at: 1700000000,
          pinned: false
        });
        return new Response(JSON.stringify(envelope), { status: 200 });
      }) as unknown as typeof fetch
    });

    const result = await pullNotes(client, keys);
    expect(result.notes).toHaveLength(2);
    expect(result.notes.map((n) => n.title)).toEqual([
      `Note ${noteId(1)}`,
      `Note ${noteId(2)}`
    ]);
    // Whole package surface, still only the four subtle methods.
    expect([...new Set(subtleCalls.map((c) => c.method))]).toEqual([
      "importKey",
      "deriveBits",
      "encrypt",
      "decrypt"
    ]);
  });
});
