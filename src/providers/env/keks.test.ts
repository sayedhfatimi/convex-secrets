import { describe, expect, test } from "vitest";
import { toBase64 } from "../../crypto/bytes.js";
import { SecretsError } from "../../shared/errors.js";
import { parseKeks } from "./keks.js";

const key = (fill: number, length = 32) => new Uint8Array(length).fill(fill);
const A = toBase64(key(0xfb));
const B = toBase64(key(0xfe));
const C = toBase64(key(0x3f));

/** The error parsing `raw` throws, checked to hold none of `secrets`. */
function failure(raw: string | undefined, ...secrets: string[]): SecretsError {
  let caught: unknown;
  try {
    parseKeks(raw);
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(SecretsError);
  const e = caught as SecretsError;
  const text = `${e.message} ${e.stack} ${JSON.stringify({ ...e })}`;
  for (const s of secrets) expect(text).not.toContain(s);
  return e;
}

describe("parseKeks", () => {
  test("parses two keyrings and versions", () => {
    const keks = parseKeks(` users:1:${A} ,users:2:${B},\n system:7:${C}\n`);
    expect([...keks.keys()]).toEqual(["users", "system"]);
    expect([...(keks.get("users")?.keys() ?? [])]).toEqual([1, 2]);
    expect(keks.get("users")?.get(1)).toEqual(key(0xfb));
    expect(keks.get("users")?.get(2)).toEqual(key(0xfe));
    expect(keks.get("system")?.get(7)).toEqual(key(0x3f));
  });

  test("unset variable is key_unavailable naming SECRETS_KEKS", () => {
    for (const raw of [undefined, "", "  \n"]) {
      const e = failure(raw);
      expect(e.code).toBe("key_unavailable");
      expect(e.message).toBe("SECRETS_KEKS is not set");
    }
  });

  test("refuses short key, duplicate version, bad keyring name", () => {
    const short = toBase64(key(0xfb, 31));
    const long = toBase64(key(0xfb, 33));
    for (const bad of [short, long, "not*base64"]) {
      const e = failure(`users:1:${A},system:1:${bad}`, A, bad);
      expect(e.code).toBe("invalid_argument");
      expect(e.keyring).toBe("system");
      expect(e.message).toContain("entry 2");
      expect(e.message).toContain('"system"');
    }

    const dup = failure(`users:1:${A},users:1:${B}`, A, B);
    expect(dup.code).toBe("invalid_argument");
    expect(dup.keyring).toBe("users");
    expect(dup.message).toContain("entry 2");
    expect(dup.message).toContain("version 1");

    const name = failure(`users:1:${A},Bad_Name:1:${B}`, A, B, "Bad_Name");
    expect(name.code).toBe("invalid_argument");
    expect(name.keyring).toBeUndefined();
    expect(name.message).toContain("entry 2");
  });

  test("refuses bad versions and shapes without echoing the entry", () => {
    for (const version of ["0", "-1", "1.5", "01", "x", "", "9".repeat(20)]) {
      const e = failure(`users:${version}:${A}`, A);
      expect(e.code).toBe("invalid_argument");
      expect(e.message).toContain("entry 1");
    }
    // A key pasted alone, out of order, or an empty entry.
    for (const raw of [A, `${A}:1:users`, `users:${A}`, `users:1:${A}:x`]) {
      expect(failure(raw, A).code).toBe("invalid_argument");
    }
    const empty = failure(`users:1:${A},`, A);
    expect(empty.code).toBe("invalid_argument");
    expect(empty.message).toContain("entry 2");
  });
});
