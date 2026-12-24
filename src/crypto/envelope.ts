import {
  integrityFailed,
  SecretsError,
  wrappedDekIntegrityFailed,
} from "../shared/errors.js";
import type {
  KekBinding,
  ReleasedKey,
  SealedGroup,
  SecretRef,
} from "../shared/types.js";
import { dekAd, valueAd } from "./ad.js";
import { fromBase64, fromUtf8, toBase64, utf8 } from "./bytes.js";

/**
 * The crypto core, format v1 (`docs/format.md`): AES-256-GCM with WebCrypto
 * only. A sealed value or wrapped DEK is standard base64 of
 * `0x01 ‖ nonce (12) ‖ ciphertext ‖ tag (16)`, with associated data binding
 * it to where it belongs (`ad.ts`). No Convex import: the `./envelope` entry
 * re-exports this for code outside Convex.
 *
 * Best effort at not leaving key or plaintext bytes behind: every copy of
 * key or plaintext bytes this module makes (the key bytes handed to
 * `importKey`, the plaintext handed to `encrypt`, the bytes `decrypt` opens
 * to, a released key decoded) is zeroed once WebCrypto or the caller is
 * done with it. The
 * caller's own arrays, the arrays returned to it and every string (a
 * value, or a key as base64) are not: strings can't be zeroed, and the
 * runtime may hold copies of its own.
 */

/** The version byte of the stored formats. */
export const FORMAT_VERSION = 1;

const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + NONCE_BYTES;

const subtle = () => globalThis.crypto.subtle;

async function aesKey(
  raw: Uint8Array,
  usage: "encrypt" | "decrypt",
  what: string,
): Promise<CryptoKey> {
  if (raw.length !== KEY_BYTES) {
    throw new SecretsError(
      "invalid_argument",
      `${what} must be ${KEY_BYTES} bytes; this one is ${raw.length}`,
    );
  }
  // WebCrypto copies the key bytes when called, so the copy made here is
  // zeroed once the import is done, whatever its outcome.
  const copy = new Uint8Array(raw);
  try {
    return await subtle().importKey("raw", copy, { name: "AES-GCM" }, false, [
      usage,
    ]);
  } finally {
    copy.fill(0);
  }
}

/** A fresh random 96-bit nonce. */
function freshNonce(): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
}

async function seal(
  key: CryptoKey,
  ad: Uint8Array<ArrayBuffer>,
  plaintext: Uint8Array,
  nonce: Uint8Array,
): Promise<string> {
  if (nonce.length !== NONCE_BYTES) {
    throw new SecretsError(
      "invalid_argument",
      `a nonce must be ${NONCE_BYTES} bytes`,
    );
  }
  const iv = new Uint8Array(nonce);
  const copy = new Uint8Array(plaintext);
  let sealed: Uint8Array;
  try {
    sealed = new Uint8Array(
      await subtle().encrypt(
        { name: "AES-GCM", iv, additionalData: ad, tagLength: TAG_BYTES * 8 },
        key,
        copy,
      ),
    );
  } finally {
    copy.fill(0);
  }
  const out = new Uint8Array(HEADER_BYTES + sealed.length);
  out[0] = FORMAT_VERSION;
  out.set(iv, 1);
  out.set(sealed, HEADER_BYTES);
  return toBase64(out);
}

/** The plaintext bytes, or `null` for anything that fails to open (shape, version or tag). */
async function open(
  key: CryptoKey,
  ad: Uint8Array<ArrayBuffer>,
  blob: string,
): Promise<Uint8Array<ArrayBuffer> | null> {
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = fromBase64(blob);
  } catch {
    return null;
  }
  if (bytes.length < HEADER_BYTES + TAG_BYTES) return null;
  if (bytes[0] !== FORMAT_VERSION) return null;
  try {
    return new Uint8Array(
      await subtle().decrypt(
        {
          name: "AES-GCM",
          iv: bytes.slice(1, HEADER_BYTES),
          additionalData: ad,
          tagLength: TAG_BYTES * 8,
        },
        key,
        bytes.slice(HEADER_BYTES),
      ),
    );
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/**
 * `plaintext` sealed under `dek` for `ref`, with a given nonce. Golden
 * vectors only: a reused nonce breaks GCM.
 * @internal
 */
export async function sealWithNonce(
  dek: Uint8Array,
  ref: SecretRef,
  plaintext: string,
  nonce: Uint8Array,
): Promise<string> {
  const key = await aesKey(dek, "encrypt", "a data key");
  const bytes = utf8(plaintext);
  try {
    return await seal(key, valueAd(ref), bytes, nonce);
  } finally {
    bytes.fill(0);
  }
}

/** `plaintext` sealed under the group's `dek` for `ref`, with a fresh random nonce. */
export function sealValue(
  dek: Uint8Array,
  ref: SecretRef,
  plaintext: string,
): Promise<string> {
  return sealWithNonce(dek, ref, plaintext, freshNonce());
}

/**
 * The value sealed for `ref`. Throws `integrity` when the ciphertext was
 * changed, has another version byte, or was sealed for another row.
 */
export async function openValue(
  dek: Uint8Array,
  ref: SecretRef,
  ciphertext: string,
): Promise<string> {
  const key = await aesKey(dek, "decrypt", "a data key");
  const plain = await open(key, valueAd(ref), ciphertext);
  if (plain === null) throw integrityFailed(ref);
  try {
    return fromUtf8(plain);
  } catch {
    throw integrityFailed(ref);
  } finally {
    plain.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Data keys (env keyrings)
// ---------------------------------------------------------------------------

function assertVersion(version: number): void {
  if (!Number.isSafeInteger(version) || version < 0) {
    throw new SecretsError(
      "invalid_argument",
      "a KEK version must be a non-negative integer",
    );
  }
}

/** A new random 256-bit DEK. Needs real randomness: Convex refuses it in a query or mutation. */
export async function generateDek(): Promise<Uint8Array<ArrayBuffer>> {
  const key = await subtle().generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"],
  );
  return new Uint8Array(await subtle().exportKey("raw", key));
}

/**
 * `dek` wrapped under env KEK `kek` (version `version`) for `b`, with a
 * given nonce. Golden vectors only: a reused nonce breaks GCM.
 * @internal
 */
export async function wrapDekWithNonce(
  kek: Uint8Array,
  b: KekBinding,
  version: number,
  dek: Uint8Array,
  nonce: Uint8Array,
): Promise<string> {
  assertVersion(version);
  if (dek.length !== KEY_BYTES) {
    throw new SecretsError(
      "invalid_argument",
      `a data key must be ${KEY_BYTES} bytes; this one is ${dek.length}`,
      { group: b.group, keyring: b.keyring, ...tenantOf(b) },
    );
  }
  const key = await aesKey(kek, "encrypt", "a KEK");
  return seal(key, dekAd(b, version), dek, nonce);
}

/** `dek` wrapped under env KEK `kek` (version `version`) for `b`, with a fresh random nonce. */
export function wrapDek(
  kek: Uint8Array,
  b: KekBinding,
  version: number,
  dek: Uint8Array,
): Promise<string> {
  return wrapDekWithNonce(kek, b, version, dek, freshNonce());
}

/**
 * The DEK `wrapped` holds. Throws `integrity` when it was changed, has
 * another version byte, or was wrapped for another group, keyring or KEK
 * version.
 */
export async function unwrapDek(
  kek: Uint8Array,
  b: KekBinding,
  version: number,
  wrapped: string,
): Promise<Uint8Array<ArrayBuffer>> {
  assertVersion(version);
  const key = await aesKey(kek, "decrypt", "a KEK");
  const dek = await open(key, dekAd(b, version), wrapped);
  if (dek === null || dek.length !== KEY_BYTES) {
    dek?.fill(0);
    throw wrappedDekIntegrityFailed(b);
  }
  return dek;
}

const tenantOf = (x: { tenant?: string }) =>
  x.tenant === undefined ? {} : { tenant: x.tenant };

// ---------------------------------------------------------------------------
// Released keys (for code outside Convex)
// ---------------------------------------------------------------------------

/**
 * Every value of `sealed`, by name, opened with `released` (from
 * `releaseKey`). Refuses a key for another DEK or format version with
 * `integrity`; so does any ciphertext that fails to open.
 */
export async function openSealed(
  released: ReleasedKey,
  sealed: SealedGroup,
): Promise<Record<string, string>> {
  const at = { group: sealed.group, ...tenantOf(sealed) };
  const where = `group "${sealed.group}"${
    sealed.tenant === undefined ? "" : ` of tenant "${sealed.tenant}"`
  }`;
  if (
    released.formatVersion !== FORMAT_VERSION ||
    sealed.formatVersion !== FORMAT_VERSION
  ) {
    throw new SecretsError(
      "integrity",
      `${where} is in format version ${sealed.formatVersion} and the key in ${released.formatVersion}; this package reads version ${FORMAT_VERSION}`,
      at,
    );
  }
  if (released.dekVersion !== sealed.dekVersion) {
    throw new SecretsError(
      "integrity",
      `the released key is DEK version ${released.dekVersion} but ${where} is at version ${sealed.dekVersion}: release the group's key again`,
      at,
    );
  }
  let dek: Uint8Array;
  try {
    dek = fromBase64(released.dek);
  } catch {
    dek = new Uint8Array(0);
  }
  try {
    if (dek.length !== KEY_BYTES) {
      throw new SecretsError(
        "invalid_argument",
        `the released key for ${where} is not ${KEY_BYTES} bytes of standard base64`,
        at,
      );
    }
    // `allSettled`, so `dek` is zeroed only once no open still needs it.
    const results = await Promise.allSettled(
      sealed.secrets.map(
        async (s) =>
          [
            s.name,
            await openValue(dek, { ...at, name: s.name }, s.ciphertext),
          ] as const,
      ),
    );
    const entries = results.map((r) => {
      if (r.status === "rejected") throw r.reason;
      return r.value;
    });
    // `fromEntries` defines own properties, so a secret named `__proto__` is kept.
    return Object.fromEntries(entries);
  } finally {
    dek.fill(0);
  }
}
