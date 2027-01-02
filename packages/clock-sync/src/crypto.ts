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
 * Clock protocol v5.1 crypto layer (spec §2, §3, §6, §8.6, §9a R4).
 *
 * Byte layouts implemented here (byte-exact, unit-tested against the
 * cross-verified web client and trudido implementations):
 *   - KEK  = argon2id(password, salt, m=65536 KiB, t=3, p=1, len=32)    §2/§3
 *   - AES1 = AES-256-GCM-open(KEK, wrapped), wrapped = 60B =
 *            12B nonce || 32B ct || 16B tag, AAD = ASCII("boot")        §3/§8.1
 *   - subkeys = HKDF-SHA256(ikm = AES1, salt = "", info =
 *            "clock-v5/<domain>")                                       §3
 *     derived here (phone class): K_data, K_c2u, AUTH_UI. AUTH_CLOCK is
 *     deliberately NOT derived (§3 key ledger: clock engine only).
 *   - row AAD = u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep)     §6
 *   - phone invite parse + unlock (password and passwordless paths)    §8.6
 *
 * ENVIRONMENT / RANDOMNESS (documented choice):
 *   Every primitive runs on the standard WebCrypto API
 *   (globalThis.crypto.subtle for HKDF/AES-GCM, .getRandomValues for
 *   nonces). Node >= 19 provides it natively, so CI and unit tests run
 *   the exact code the phone will run. React Native's default runtime does
 *   NOT expose crypto.subtle: wave-6 mobile integration must bridge a
 *   WebCrypto provider (e.g. react-native-quick-crypto or expo-crypto's
 *   webcrypto) plus react-native-get-random-values for getRandomValues, or
 *   re-implement these primitives on @notesnook/sodium (libsodium) — the
 *   surface here is intentionally tiny so either path is mechanical.
 *   The ONLY dependency is hash-wasm (argon2id, the same WASM argon2
 *   @notesnook/core already depends on), used solely for the invite
 *   password path and injectable via UnlockOptions.argon2id so a RN build
 *   without WASM support can swap in a native KDF without touching the
 *   byte layouts.
 */

import { argon2id as hashWasmArgon2id } from "hash-wasm";

export const PASSWORD_LEN_MIN = 40;
export const WRAPPED_LEN = 60;
export const GCM_NONCE_LEN = 12;
export const GCM_TAG_LEN = 16;
export const ROW_CT_MAX = 65536;

/** Argon2id KDF defaults (spec §2 KDF_DEFAULT). */
export const KDF_DEFAULT = { m_kib: 65536, t: 3, p: 1 };

export interface Argon2Params {
  m_kib: number;
  t: number;
  p: number;
}

/** Base error for the whole clock-sync package; `code` is stable. */
export class ClockSyncError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ClockSyncError";
    this.code = code;
  }
}

// ---------------------------------------------------------------- encoding

const B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8ToBytes(text: string): Uint8Array {
  return textEncoder.encode(text);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex))
    throw new ClockSyncError("encoding_invalid", "invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
    out +=
      i + 1 < bytes.length ? B64_ALPHABET[((b1 & 15) << 2) | (b2 >> 6)] : "=";
    out += i + 2 < bytes.length ? B64_ALPHABET[b2 & 63] : "=";
  }
  return out;
}

export function base64ToBytes(text: string): Uint8Array {
  if (text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text))
    throw new ClockSyncError("encoding_invalid", "invalid base64 string");
  let pad = 0;
  if (text.endsWith("==")) pad = 2;
  else if (text.endsWith("=")) pad = 1;
  const out = new Uint8Array((text.length / 4) * 3 - pad);
  let offset = 0;
  let buffer = 0;
  let bits = 0;
  for (const ch of text) {
    if (ch === "=") break;
    const value = B64_ALPHABET.indexOf(ch);
    if (value < 0)
      throw new ClockSyncError("encoding_invalid", "invalid base64 character");
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[offset++] = (buffer >> bits) & 0xff;
    }
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const array of arrays) {
    out.set(array, offset);
    offset += array.length;
  }
  return out;
}

export function u8(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xff)
    throw new ClockSyncError("value_invalid", "u8 out of range");
  return new Uint8Array([value]);
}

export function u32be(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff)
    throw new ClockSyncError("value_invalid", "u32 out of range");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function isU32(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xffffffff
  );
}

// -------------------------------------------------------------- webcrypto

function subtle(): SubtleCrypto {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || !webcrypto.subtle)
    throw new ClockSyncError(
      "no_webcrypto",
      "globalThis.crypto.subtle is unavailable (Node >= 19 has it natively; " +
        "React Native needs a WebCrypto polyfill, see module docstring)"
    );
  return webcrypto.subtle;
}

export function randomBytes(length: number): Uint8Array {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || typeof webcrypto.getRandomValues !== "function")
    throw new ClockSyncError(
      "no_webcrypto",
      "globalThis.crypto.getRandomValues is unavailable"
    );
  return webcrypto.getRandomValues(new Uint8Array(length));
}

/**
 * TS 5.7+ typed-array generics (Uint8Array<ArrayBufferLike>) do not satisfy
 * WebCrypto's BufferSource (ArrayBufferView<ArrayBuffer>). Every buffer here
 * is created over a plain ArrayBuffer, so the cast is sound and keeps the
 * package compiling on both older and newer TypeScript lib definitions.
 */
function bufferSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

/** HKDF-SHA256 (spec §3: salt = "", info = "clock-v5/<domain>"). */
export async function hkdf(
  ikm: Uint8Array,
  info: Uint8Array,
  len = 32,
  salt: Uint8Array = new Uint8Array(0)
): Promise<Uint8Array> {
  const key = await subtle().importKey(
    "raw",
    bufferSource(ikm),
    "HKDF",
    false,
    ["deriveBits"]
  );
  const bits = await subtle().deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: bufferSource(salt),
      info: bufferSource(info)
    },
    key,
    len * 8
  );
  return new Uint8Array(bits);
}

async function importAesGcmKey(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== 32)
    throw new ClockSyncError("key_invalid", "AES-256 key must be 32 bytes");
  return subtle().importKey("raw", bufferSource(raw), "AES-GCM", false, [
    "encrypt",
    "decrypt"
  ]);
}

/** AES-256-GCM seal; returns ct || 16B tag (spec §2/§6). */
export async function gcmEncrypt(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (nonce.length !== GCM_NONCE_LEN)
    throw new ClockSyncError("nonce_invalid", "GCM nonce must be 12 bytes");
  const key = await importAesGcmKey(keyBytes);
  const out = await subtle().encrypt(
    {
      name: "AES-GCM",
      iv: bufferSource(nonce),
      additionalData: bufferSource(aad),
      tagLength: 128
    },
    key,
    bufferSource(plaintext)
  );
  return new Uint8Array(out);
}

/** AES-256-GCM open; throws ClockSyncError("gcm_auth_failed") on tamper. */
export async function gcmDecrypt(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  ctAndTag: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (nonce.length !== GCM_NONCE_LEN)
    throw new ClockSyncError("nonce_invalid", "GCM nonce must be 12 bytes");
  if (ctAndTag.length < GCM_TAG_LEN)
    throw new ClockSyncError("row_invalid", "ciphertext shorter than GCM tag");
  const key = await importAesGcmKey(keyBytes);
  try {
    const out = await subtle().decrypt(
      {
        name: "AES-GCM",
        iv: bufferSource(nonce),
        additionalData: bufferSource(aad),
        tagLength: 128
      },
      key,
      bufferSource(ctAndTag)
    );
    return new Uint8Array(out);
  } catch {
    throw new ClockSyncError(
      "gcm_auth_failed",
      "AES-GCM authentication failed"
    );
  }
}

// ----------------------------------------------------- §3 key hierarchy

/** Key-domain strings, re-versioned "clock-v5/<domain>" (spec §3). */
export function domainString(domain: string): Uint8Array {
  return utf8ToBytes("clock-v5/" + domain);
}

export interface Subkeys {
  kData: Uint8Array;
  kC2u: Uint8Array;
  authUi: Uint8Array;
  authUiHex: string;
}

/** Phone-class keys unlocked from an invite (§8.6) or cached. */
export interface ClockKeys extends Subkeys {
  /** Epoch the keys are bound to (from the invite / last-seen config). */
  ep: number;
  /**
   * Password-derived KEK (argon2id), present ONLY on the password unlock
   * path (passwordless invites never see a KEK). Held RAM-only with the
   * rest of the keys so a §15 epoch move can re-unwrap AES1 from a
   * refreshed /config wrapped blob (see refetchKeysAfterEpochMove in
   * notes.ts) without re-running the KDF; a passwordless client cannot
   * re-derive and must re-unlock with a fresh invite.
   */
  kek?: Uint8Array;
}

/** HKDF subkeys from AES1 (§3). AUTH_CLOCK is never derived here. */
export async function deriveSubkeys(aes1: Uint8Array): Promise<Subkeys> {
  if (aes1.length !== 32)
    throw new ClockSyncError("key_invalid", "AES1 must be 32 bytes");
  const kData = await hkdf(aes1, domainString("K_data"));
  const kC2u = await hkdf(aes1, domainString("K_c2u"));
  const authUi = await hkdf(aes1, domainString("AUTH_UI"));
  return { kData, kC2u, authUi, authUiHex: bytesToHex(authUi) };
}

// ------------------------------------------------------- §6 row envelope

export interface RowEnvelope {
  id: string;
  ver: number;
  ep: number;
  /** base64, 12 bytes. */
  nonce: string;
  /** base64, ct || 16B tag. */
  ct: string;
}

export interface DecryptedRow<T = unknown> {
  id: string;
  ver: number;
  ep: number;
  payload: T;
}

/** Row AAD (§6): u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep). */
export function rowAad(id: string, ver: number, ep: number): Uint8Array {
  if (typeof id !== "string" || id.length < 1 || id.length > 255)
    throw new ClockSyncError("row_invalid", "row id length must be 1..255");
  const idBytes = utf8ToBytes(id); // ids are ASCII per §6; utf8 == ascii
  if (idBytes.length > 255)
    throw new ClockSyncError("row_invalid", "row id length must be 1..255");
  return concatBytes(u8(idBytes.length), idBytes, u32be(ver), u32be(ep));
}

export async function decryptRow<T = unknown>(
  kData: Uint8Array,
  envelope: RowEnvelope
): Promise<DecryptedRow<T>> {
  const nonce = base64ToBytes(envelope.nonce);
  const ct = base64ToBytes(envelope.ct);
  if (nonce.length !== GCM_NONCE_LEN)
    throw new ClockSyncError("row_invalid", "row nonce must be 12 bytes");
  if (ct.length < GCM_TAG_LEN || ct.length > ROW_CT_MAX)
    throw new ClockSyncError("row_invalid", "row ct length out of range");
  const plaintext = await gcmDecrypt(
    kData,
    nonce,
    ct,
    rowAad(envelope.id, envelope.ver, envelope.ep)
  );
  try {
    const payload = JSON.parse(bytesToUtf8(plaintext)) as T;
    return { id: envelope.id, ver: envelope.ver, ep: envelope.ep, payload };
  } catch {
    throw new ClockSyncError("row_invalid", "row payload is not valid JSON");
  }
}

/**
 * Seals a row envelope (§6). v1 is read-focused (the note: namespace does
 * not write yet) — kept for tests and the future write path.
 */
export async function encryptRow(
  kData: Uint8Array,
  id: string,
  ver: number,
  ep: number,
  payload: unknown
): Promise<RowEnvelope> {
  const nonce = randomBytes(GCM_NONCE_LEN);
  const plaintext = utf8ToBytes(JSON.stringify(payload));
  if (plaintext.length + GCM_TAG_LEN > ROW_CT_MAX)
    throw new ClockSyncError(
      "row_invalid",
      "payload too large (§2 ROW_CT_MAX)"
    );
  const ct = await gcmEncrypt(kData, nonce, plaintext, rowAad(id, ver, ep));
  return {
    id,
    ver,
    ep,
    nonce: bytesToBase64(nonce),
    ct: bytesToBase64(ct)
  };
}

// ------------------------------------------- §8.6 invite parse + unlock

export interface ClockInvite {
  ep: number;
  kdf?: string;
  kdfParams?: Record<string, unknown>;
  salt?: Uint8Array;
  wrapped?: Uint8Array;
  authUiHex: string;
  aes1?: Uint8Array;
  passwordless: boolean;
}

const HEX64_RE = /^[0-9a-f]{64}$/;

function intParam(
  params: Record<string, unknown> | undefined,
  key: string,
  fallback: number
): number {
  const value = params?.[key];
  if (value === undefined || value === null) return fallback;
  if (!isU32(value) || value < 1)
    throw new ClockSyncError(
      "invite_invalid",
      `invite: kdf_params.${key} must be a positive u32`
    );
  return value;
}

/**
 * Parses and shape-validates an invite (§8.6 invite JSON v1; §9a R4:
 * validate shape before acting, ep=0 is never valid).
 */
export function parseInvite(input: string | unknown): ClockInvite {
  let obj: unknown = input;
  if (typeof input === "string") {
    try {
      obj = JSON.parse(input);
    } catch {
      throw new ClockSyncError("invite_invalid", "invite is not valid JSON");
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj))
    throw new ClockSyncError("invite_invalid", "invite must be an object");
  const record = obj as Record<string, unknown>;
  if (record.v !== 1)
    throw new ClockSyncError("invite_invalid", 'invite: expected {"v":1,...}');
  const ep = record.ep;
  if (!isU32(ep) || ep < 1)
    throw new ClockSyncError(
      "invite_invalid",
      "invite: ep must be a u32 >= 1 (spec §9a R4: ep=0 is never valid)"
    );
  const authUi = record.auth_ui;
  if (typeof authUi !== "string" || !HEX64_RE.test(authUi))
    throw new ClockSyncError(
      "invite_invalid",
      "invite: auth_ui must be 64 lowercase hex chars"
    );
  if (typeof record.aes1 === "string") {
    // Passwordless variant (§8.6): {v, ep, aes1, auth_ui}.
    let aes1: Uint8Array;
    try {
      aes1 = base64ToBytes(record.aes1);
    } catch {
      throw new ClockSyncError("invite_invalid", "invite: aes1 must be base64");
    }
    if (aes1.length !== 32)
      throw new ClockSyncError(
        "invite_invalid",
        "invite: aes1 must be 32 bytes (base64)"
      );
    return { ep, authUiHex: authUi, aes1, passwordless: true };
  }
  // Password variant (§8.6): {v, ep, kdf, kdf_params, salt, wrapped, auth_ui}.
  const kdf = record.kdf;
  if (typeof kdf !== "string" || (kdf !== "argon2id" && kdf !== "pbkdf2"))
    throw new ClockSyncError("invite_invalid", "invite: unsupported kdf");
  const kdfParams = record.kdf_params;
  if (!kdfParams || typeof kdfParams !== "object" || Array.isArray(kdfParams))
    throw new ClockSyncError("invite_invalid", "invite: missing kdf_params");
  let salt: Uint8Array;
  try {
    salt = hexToBytes(record.salt as string);
  } catch {
    throw new ClockSyncError("invite_invalid", "invite: salt must be hex");
  }
  if (salt.length !== 16)
    throw new ClockSyncError(
      "invite_invalid",
      "invite: salt must be 16 bytes (hex32)"
    );
  let wrapped: Uint8Array;
  try {
    wrapped = base64ToBytes(record.wrapped as string);
  } catch {
    throw new ClockSyncError(
      "invite_invalid",
      "invite: wrapped must be base64"
    );
  }
  if (wrapped.length !== WRAPPED_LEN)
    throw new ClockSyncError(
      "invite_invalid",
      "invite: wrapped must be 60 bytes (base64)"
    );
  return {
    ep,
    kdf,
    kdfParams: kdfParams as Record<string, unknown>,
    salt,
    wrapped,
    authUiHex: authUi,
    passwordless: false
  };
}

/** Injectable argon2id (password, salt, params) -> 32B KEK. */
export type Argon2IdFn = (
  password: Uint8Array,
  salt: Uint8Array,
  params: Argon2Params
) => Promise<Uint8Array>;

async function defaultArgon2id(
  password: Uint8Array,
  salt: Uint8Array,
  params: Argon2Params
): Promise<Uint8Array> {
  const out = await hashWasmArgon2id({
    password,
    salt,
    iterations: params.t,
    parallelism: params.p,
    memorySize: params.m_kib, // hash-wasm takes KiB, matching §2
    hashLength: 32,
    outputType: "binary"
  });
  return out as Uint8Array;
}

/** KEK = argon2id(PASSWORD, salt) — spec §2/§3; password >= 40 chars. */
export async function deriveKekFromPassword(
  password: string,
  salt: Uint8Array,
  params: Argon2Params = KDF_DEFAULT,
  argon2idFn: Argon2IdFn = defaultArgon2id
): Promise<Uint8Array> {
  if (typeof password !== "string" || password.length < PASSWORD_LEN_MIN)
    throw new ClockSyncError(
      "password_too_short",
      `password must be >= ${PASSWORD_LEN_MIN} characters (spec §2)`
    );
  if (salt.length < 16)
    throw new ClockSyncError("invite_invalid", "kdf salt must be >= 16 bytes");
  return argon2idFn(utf8ToBytes(password), salt, params);
}

/**
 * AES-256-GCM unwrap of the 60B bootstrap wrap, AAD = ASCII("boot")
 * (§3/§8.1). Auth failure maps to "wrong_password".
 */
export async function unwrapAes1(
  kek: Uint8Array,
  wrapped: Uint8Array
): Promise<Uint8Array> {
  if (wrapped.length !== WRAPPED_LEN)
    throw new ClockSyncError(
      "invite_invalid",
      "wrapped blob must be 60 bytes (12 nonce + 32 ct + 16 tag)"
    );
  let aes1: Uint8Array;
  try {
    aes1 = await gcmDecrypt(
      kek,
      wrapped.slice(0, 12),
      wrapped.slice(12),
      utf8ToBytes("boot")
    );
  } catch (error) {
    if (error instanceof ClockSyncError && error.code === "gcm_auth_failed")
      throw new ClockSyncError(
        "wrong_password",
        "wrong password (bootstrap wrap authentication failed)"
      );
    throw error;
  }
  if (aes1.length !== 32)
    throw new ClockSyncError(
      "invite_invalid",
      "unwrapped AES1 is not 32 bytes"
    );
  return aes1;
}

export interface UnlockOptions {
  /** Override argon2id (e.g. a native KDF under React Native). */
  argon2id?: Argon2IdFn;
}

/**
 * Unlocks phone-class keys from an invite (§8.6 — the first-unlock path).
 *
 * Password path: KEK from the SAME >= 40-char password + salt, unwrap AES1
 * from `wrapped` (AAD "boot"), then HKDF subkeys per §3; AUTH_UI is
 * cross-checked against the invite's. Passwordless path: AES1 arrives
 * directly; same subkey derivation and cross-check.
 */
export async function unlockInvite(
  invite: ClockInvite,
  password?: string,
  options: UnlockOptions = {}
): Promise<ClockKeys> {
  let aes1: Uint8Array;
  let kek: Uint8Array | undefined;
  if (invite.passwordless) {
    if (password !== undefined && password !== "")
      throw new ClockSyncError(
        "invite_invalid",
        "passwordless invite: do not pass a password"
      );
    aes1 = invite.aes1 as Uint8Array;
  } else {
    if (password === undefined || password === "")
      throw new ClockSyncError(
        "password_required",
        "this invite requires a password"
      );
    if (password.length < PASSWORD_LEN_MIN)
      throw new ClockSyncError(
        "password_too_short",
        `password too short (minimum ${PASSWORD_LEN_MIN} characters)`
      );
    if (invite.kdf !== "argon2id")
      throw new ClockSyncError(
        "kdf_unsupported",
        `kdf "${invite.kdf}" is legacy read-compat only and unsupported ` +
          "here (spec §2 KDF_LEGACY)"
      );
    const params: Argon2Params = {
      m_kib: intParam(invite.kdfParams, "m_kib", KDF_DEFAULT.m_kib),
      t: intParam(invite.kdfParams, "t", KDF_DEFAULT.t),
      p: intParam(invite.kdfParams, "p", KDF_DEFAULT.p)
    };
    kek = await deriveKekFromPassword(
      password,
      invite.salt as Uint8Array,
      params,
      options.argon2id
    );
    aes1 = await unwrapAes1(kek, invite.wrapped as Uint8Array);
  }
  const subkeys = await deriveSubkeys(aes1);
  if (subkeys.authUiHex !== invite.authUiHex)
    throw new ClockSyncError(
      "auth_ui_mismatch",
      "AUTH_UI cross-check failed: invite is corrupt or mistyped"
    );
  // Password path only: keep the KEK with the keys so a §15 epoch move
  // can re-unwrap a refreshed wrap (refetchKeysAfterEpochMove) without
  // re-running argon2id. Passwordless keys carry no KEK by construction.
  return { ...subkeys, ep: invite.ep, ...(kek !== undefined ? { kek } : {}) };
}
