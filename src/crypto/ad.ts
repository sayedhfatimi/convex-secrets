import type { KekBinding } from "../providers/types.js";
import type { SecretRef } from "../shared/types.js";
import { utf8 } from "./bytes.js";

/**
 * Associated data, format v1: the bytes `"cs"` and `0x01`, then for each
 * part a 4-byte big-endian length and the part's UTF-8 bytes. Lengths make
 * the encoding unambiguous: no two part lists give the same bytes.
 */

const PREFIX = [0x63, 0x73, 0x01]; // "cs", format version 1

/** The associated data for `parts`. */
export function encodeAd(parts: string[]): Uint8Array<ArrayBuffer> {
  const encoded = parts.map(utf8);
  const size = encoded.reduce((n, p) => n + 4 + p.length, PREFIX.length);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  out.set(PREFIX, 0);
  let at = PREFIX.length;
  for (const p of encoded) {
    view.setUint32(at, p.length, false);
    out.set(p, at + 4);
    at += 4 + p.length;
  }
  return out;
}

/** A value's associated data: `["value", tenant ?? "", group, name]`. */
export function valueAd(ref: SecretRef): Uint8Array<ArrayBuffer> {
  return encodeAd(["value", ref.tenant ?? "", ref.group, ref.name]);
}

/** An env-wrapped DEK's associated data: `["dek", tenant ?? "", group, keyring, String(kekVersion)]`. */
export function dekAd(
  b: KekBinding,
  kekVersion: number,
): Uint8Array<ArrayBuffer> {
  return encodeAd([
    "dek",
    b.tenant ?? "",
    b.group,
    b.keyring,
    String(kekVersion),
  ]);
}
