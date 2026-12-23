/// <reference types="vite/client" />
import { describe, expect, test } from "vitest";
import { encodeAd } from "./ad.js";
import { fromHex, toBase64, toHex } from "./bytes.js";
import {
  openValue,
  sealWithNonce,
  unwrapDek,
  wrapDekWithNonce,
} from "./envelope.js";

/**
 * Format v1's golden vectors: fixed keys and nonce give these exact bytes,
 * which `docs/format.md` publishes. They were cross-checked against
 * node:crypto's AES-256-GCM with an AD encoder written separately. A change
 * here is a format change, and needs a new version byte.
 */

const DEK = fromHex(
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
);
const KEK = fromHex(
  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
);
const NONCE = fromHex("c0c1c2c3c4c5c6c7c8c9cacb");

const VALUE_1 = {
  ref: { tenant: "t1", group: "user:abc", name: "bybit-key" },
  plaintext: "correct horse battery staple",
  ad: "6373010000000576616c756500000002743100000008757365723a6162630000000962796269742d6b6579",
  sealed:
    "AcDBwsPExcbHyMnKy2MnVRUSG+J+8LaP0VeMijc4B4ZNRcJszkuzJ2+RtcXwWXJWXX5vqg2eKBCV",
};

const VALUE_2 = {
  ref: { group: "instance", name: "resend-api-key" },
  plaintext: "pässwörd ✓",
  ad: "6373010000000576616c75650000000000000008696e7374616e63650000000e726573656e642d6170692d6b6579",
  sealed: "AcDBwsPExcbHyMnKy3CLgxQED1Xo6r3dQK4/bnrvSdeKcdtMeBgL7Hzrkg==",
};

const WRAPPED = {
  binding: { tenant: "t1", group: "user:abc", keyring: "users" },
  version: 3,
  ad: "6373010000000364656b00000002743100000008757365723a6162630000000575736572730000000133",
  wrapped:
    "AcDBwsPExcbHyMnKy2Q9goG4qOXECiY9RE6sPj850BhS9hXkQjH3tqYzynOcpc8DuzS+fvCwSmWkVU27/w==",
};

const formatDoc = Object.values(
  import.meta.glob("../../docs/format.md", {
    query: "?raw",
    import: "default",
    eager: true,
  }),
)[0] as string | undefined;

describe("format v1 vectors", () => {
  test("associated data bytes", () => {
    const { ref } = VALUE_1;
    expect(toHex(encodeAd(["value", ref.tenant, ref.group, ref.name]))).toBe(
      VALUE_1.ad,
    );
    expect(
      toHex(encodeAd(["value", "", VALUE_2.ref.group, VALUE_2.ref.name])),
    ).toBe(VALUE_2.ad);
    const b = WRAPPED.binding;
    expect(
      toHex(
        encodeAd([
          "dek",
          b.tenant,
          b.group,
          b.keyring,
          String(WRAPPED.version),
        ]),
      ),
    ).toBe(WRAPPED.ad);
  });

  test("sealed values", async () => {
    for (const v of [VALUE_1, VALUE_2]) {
      expect(await sealWithNonce(DEK, v.ref, v.plaintext, NONCE)).toBe(
        v.sealed,
      );
      expect(await openValue(DEK, v.ref, v.sealed)).toBe(v.plaintext);
    }
  });

  test("wrapped data key", async () => {
    const { binding, version } = WRAPPED;
    expect(await wrapDekWithNonce(KEK, binding, version, DEK, NONCE)).toBe(
      WRAPPED.wrapped,
    );
    const dek = await unwrapDek(KEK, binding, version, WRAPPED.wrapped);
    expect(toBase64(dek)).toBe(toBase64(DEK));
  });

  test("docs/format.md publishes these vectors", () => {
    expect(formatDoc).toBeDefined();
    const doc = formatDoc ?? "";
    for (const s of [
      toHex(DEK),
      toHex(KEK),
      toHex(NONCE),
      VALUE_1.plaintext,
      VALUE_1.ad,
      VALUE_1.sealed,
      VALUE_2.plaintext,
      VALUE_2.ad,
      VALUE_2.sealed,
      WRAPPED.ad,
      WRAPPED.wrapped,
    ]) {
      expect(doc).toContain(s);
    }
  });
});
