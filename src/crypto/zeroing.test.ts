/// <reference types="vite/client" />
import { afterEach, describe, expect, test, vi } from "vitest";
import type { ReleasedKey, SealedGroup, SecretRef } from "../shared/types.js";
import { toBase64 } from "./bytes.js";
import {
  FORMAT_VERSION,
  generateDek,
  openSealed,
  openValue,
  sealValue,
  unwrapDek,
  wrapDek,
} from "./envelope.js";

/** Every array `fromBase64` and `utf8` returned during a test. */
const made = vi.hoisted(() => ({
  fromBase64: [] as Uint8Array[],
  utf8: [] as Uint8Array[],
}));

vi.mock("./bytes.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./bytes.js")>();
  return {
    ...real,
    fromBase64: (text: string) => {
      const out = real.fromBase64(text);
      made.fromBase64.push(out);
      return out;
    },
    utf8: (text: string) => {
      const out = real.utf8(text);
      made.utf8.push(out);
      return out;
    },
  };
});

const ref: SecretRef = { tenant: "t1", group: "user:abc", name: "bybit-key" };
const binding = { tenant: "t1", group: "user:abc", keyring: "users" };
const SECRET = "sk_live_correct-horse-battery-staple";

const zeroed = (b: Uint8Array | ArrayBuffer) =>
  new Uint8Array(b).every((x) => x === 0);
const bytesOf = (b: BufferSource): Uint8Array =>
  b instanceof ArrayBuffer
    ? new Uint8Array(b)
    : new Uint8Array(b.buffer, b.byteOffset, b.byteLength);

/** What the crypto core handed WebCrypto, and what WebCrypto gave back. */
function watchSubtle() {
  const subtle = globalThis.crypto.subtle;
  const imported: Uint8Array[] = [];
  const encrypted: Uint8Array[] = [];
  const decrypted: ArrayBuffer[] = [];
  const importKey = subtle.importKey.bind(subtle);
  const encrypt = subtle.encrypt.bind(subtle);
  const decrypt = subtle.decrypt.bind(subtle);
  vi.spyOn(subtle, "importKey").mockImplementation(((
    format: "raw",
    keyData: BufferSource,
    ...rest: [AlgorithmIdentifier, boolean, KeyUsage[]]
  ) => {
    imported.push(bytesOf(keyData));
    return importKey(format, keyData, ...rest);
  }) as typeof subtle.importKey);
  vi.spyOn(subtle, "encrypt").mockImplementation(
    (algorithm, key, data: BufferSource) => {
      encrypted.push(bytesOf(data));
      return encrypt(algorithm, key, data);
    },
  );
  vi.spyOn(subtle, "decrypt").mockImplementation(
    async (algorithm, key, data) => {
      const out = await decrypt(algorithm, key, data);
      decrypted.push(out);
      return out;
    },
  );
  return { imported, encrypted, decrypted };
}

afterEach(() => {
  vi.restoreAllMocks();
  made.fromBase64.length = 0;
  made.utf8.length = 0;
});

describe("the crypto core zeroes the copies it makes", () => {
  test("sealValue: the key copy and the plaintext bytes", async () => {
    const dek = await generateDek();
    const before = new Uint8Array(dek);
    const seen = watchSubtle();
    const ciphertext = await sealValue(dek, ref, SECRET);
    expect(dek).toEqual(before);
    expect(seen.imported).toHaveLength(1);
    expect(seen.imported.every(zeroed)).toBe(true);
    expect(seen.encrypted).toHaveLength(1);
    expect(seen.encrypted.every(zeroed)).toBe(true);
    // `utf8` also encodes the associated data; the plaintext is the one of its length.
    const plain = made.utf8.filter((b) => b.length === SECRET.length);
    expect(plain).toHaveLength(1);
    expect(plain.every(zeroed)).toBe(true);
    vi.restoreAllMocks();
    expect(await openValue(dek, ref, ciphertext)).toBe(SECRET);
  });

  test("openValue: the key copy and the opened bytes", async () => {
    const dek = await generateDek();
    const ciphertext = await sealValue(dek, ref, SECRET);
    const seen = watchSubtle();
    expect(await openValue(dek, ref, ciphertext)).toBe(SECRET);
    expect(seen.imported.every(zeroed)).toBe(true);
    expect(seen.decrypted).toHaveLength(1);
    expect(seen.decrypted.every(zeroed)).toBe(true);
  });

  test("wrapDek and unwrapDek: the copies, never the caller's or the result", async () => {
    const kek = await generateDek();
    const dek = await generateDek();
    const before = { kek: new Uint8Array(kek), dek: new Uint8Array(dek) };
    const seen = watchSubtle();
    const wrapped = await wrapDek(kek, binding, 1, dek);
    expect(kek).toEqual(before.kek);
    expect(dek).toEqual(before.dek);
    expect(seen.encrypted.every(zeroed)).toBe(true);
    const unwrapped = await unwrapDek(kek, binding, 1, wrapped);
    expect(unwrapped).toEqual(before.dek);
    expect(seen.imported).toHaveLength(2);
    expect(seen.imported.every(zeroed)).toBe(true);
  });

  test("openSealed: the decoded released key, opened or refused", async () => {
    const dek = await generateDek();
    const released: ReleasedKey = {
      formatVersion: FORMAT_VERSION,
      dekVersion: 1,
      dek: toBase64(dek),
    } as ReleasedKey;
    const sealed = {
      formatVersion: FORMAT_VERSION,
      tenant: "t1",
      group: "user:abc",
      dekVersion: 1,
      secrets: [
        { name: "bybit-key", ciphertext: await sealValue(dek, ref, SECRET) },
      ],
    } as SealedGroup;
    made.fromBase64.length = 0;
    expect(await openSealed(released, sealed)).toEqual({
      "bybit-key": SECRET,
    });
    const keyCopies = made.fromBase64.filter((b) => b.length === 32);
    expect(keyCopies).toHaveLength(1);
    expect(keyCopies.every(zeroed)).toBe(true);

    made.fromBase64.length = 0;
    const other = {
      ...sealed,
      secrets: [{ name: "x", ciphertext: "AAAA", updatedAt: 0 }],
    };
    await expect(openSealed(released, other)).rejects.toMatchObject({
      code: "integrity",
    });
    const refused = made.fromBase64.filter((b) => b.length === 32);
    expect(refused).toHaveLength(1);
    expect(refused.every(zeroed)).toBe(true);
  });
});
