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
 * WebCrypto bridge for @notesnook/clock-sync (clock protocol v5.1).
 *
 * Hermes (the app's JS runtime) ships no crypto.subtle. The app already
 * polyfills crypto.getRandomValues via react-native-get-random-values
 * (imported in index.js); this module adds the missing SubtleCrypto half
 * backed by react-native-quick-crypto (Margelo; JSI + the Node crypto
 * engine ncrypto/OpenSSL). The subset of SubtleCrypto the clock-sync
 * package uses — importKey("raw", AES-GCM/HKDF), encrypt/decrypt
 * (AES-GCM), deriveBits (HKDF) — is implemented natively there; the
 * contract is pinned by packages/clock-sync/__tests__/bridge-contract.test.ts.
 *
 * The require() of react-native-quick-crypto is intentionally lazy: its
 * dependency react-native-quick-base64 calls
 * TurboModuleRegistry.getEnforcing() at module scope, and this bundle also
 * runs inside the iOS share extension, where the app's native modules are
 * not linked. index.js therefore only calls installClockSyncWebCrypto()
 * in the main app process.
 *
 * The bridge deliberately does NOT call quick-crypto's install() — that
 * would also replace global.Buffer and the base64 globals; instead we
 * install exactly the WebCrypto surface (getRandomValues preserved from
 * the existing polyfill + subtle) and touch nothing else.
 */

interface QuickCryptoModule {
  getRandomValues: Crypto["getRandomValues"];
  subtle: SubtleCrypto;
}

let installed = false;

/**
 * Installs globalThis.crypto with a SubtleCrypto provider (idempotent).
 * Must run before any @notesnook/clock-sync function is called — those
 * read globalThis.crypto lazily at call time, so installing right before
 * first use is also fine.
 */
export function installClockSyncWebCrypto(): void {
  if (installed) return;
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const quickCrypto = require(
    "react-native-quick-crypto"
  ) as QuickCryptoModule;

  const existing = globalThis.crypto;
  const getRandomValues =
    existing && typeof existing.getRandomValues === "function"
      ? existing.getRandomValues.bind(existing)
      : quickCrypto.getRandomValues.bind(quickCrypto);

  globalThis.crypto = {
    getRandomValues,
    subtle: quickCrypto.subtle
  } as unknown as Crypto;
  installed = true;
}
