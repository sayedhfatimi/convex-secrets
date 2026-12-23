import { ConvexError } from "convex/values";
import { describe, expect, test } from "vitest";
import { fromConvexError, toConvexError } from "./convexErrors.js";
import {
  ERROR_CODES,
  hintTooLong,
  integrityFailed,
  SecretsError,
  valueTooLarge,
} from "./errors.js";
import { MAX_HINT_CHARS, MAX_VALUE_BYTES } from "./types.js";

const full = () =>
  new SecretsError("access_denied", "KMS refused Decrypt for keyring users", {
    keyring: "users",
    tenant: "t1",
    group: "user:abc",
    secretName: "bybit-key",
    causes: [
      "the key policy has no IAM statement",
      "the context condition does not match",
    ],
  });

describe("SecretsError", () => {
  test("carries its code and fields", () => {
    const e = full();
    expect(e).toBeInstanceOf(Error);
    expect(e.name).toBe("SecretsError");
    expect(e.code).toBe("access_denied");
    expect(e.keyring).toBe("users");
    expect(e.tenant).toBe("t1");
    expect(e.group).toBe("user:abc");
    expect(e.secretName).toBe("bybit-key");
    expect(e.causes).toHaveLength(2);
    expect(e.message).toBe("KMS refused Decrypt for keyring users");
  });

  test("SecretsError round-trips through ConvexError data", () => {
    const e = full();
    const c = toConvexError(e);
    expect(c).toBeInstanceOf(ConvexError);
    expect(c.data).toEqual({
      code: "access_denied",
      message: "KMS refused Decrypt for keyring users",
      keyring: "users",
      tenant: "t1",
      group: "user:abc",
      name: "bybit-key",
      causes: [
        "the key policy has no IAM statement",
        "the context condition does not match",
      ],
    });
    const back = fromConvexError(c);
    expect(back).toBeInstanceOf(SecretsError);
    expect(back).toMatchObject({
      code: e.code,
      message: e.message,
      keyring: e.keyring,
      tenant: e.tenant,
      group: e.group,
      secretName: e.secretName,
      causes: e.causes,
    });

    // Absent fields stay absent: a Convex value has no undefined fields.
    const bare = toConvexError(new SecretsError("not_found", "no such group"));
    expect(bare.data).toEqual({ code: "not_found", message: "no such group" });
    expect(Object.keys(fromConvexError(bare) as SecretsError)).not.toContain(
      "tenant",
    );

    // A JSON string, as `invokeFunction` serialises `data` at a function
    // boundary (convex-test restores it; other paths may not).
    const fromString = fromConvexError(new ConvexError(JSON.stringify(c.data)));
    expect(fromString).toBeInstanceOf(SecretsError);
    expect((fromString as SecretsError).code).toBe("access_denied");

    // Duck-typed, as an error from another copy of `convex` arrives.
    const duck = Object.assign(new Error("x"), {
      data: { code: "integrity", message: "m" },
    });
    expect((fromConvexError(duck) as SecretsError).code).toBe("integrity");

    // Anything else is returned unchanged.
    const other = new ConvexError({ code: "NOT_A_CODE", message: "m" });
    expect(fromConvexError(other)).toBe(other);
    const plain = new Error("boom");
    expect(fromConvexError(plain)).toBe(plain);
    expect(fromConvexError("text")).toBe("text");
    expect(fromConvexError(e)).toBe(e);
    expect(new Set(ERROR_CODES).size).toBe(9);
  });

  test("message never contains a value", () => {
    const value = `sk_live_${"9".repeat(MAX_VALUE_BYTES)}`;
    const ref = { tenant: "t1", group: "user:abc", name: "stripe" };
    const hint = { text: `hint-${"h".repeat(MAX_HINT_CHARS)}` };
    const made = [
      valueTooLarge(ref, new TextEncoder().encode(value).length),
      hintTooLong(ref, hint.text.length),
      integrityFailed(ref),
    ];
    for (const e of made) {
      expect(e).toBeInstanceOf(SecretsError);
      expect(e.code).toMatch(/invalid_argument|integrity/);
      expect(e.message).not.toContain(value);
      expect(e.message).not.toContain("sk_live_");
      expect(e.message).not.toContain(hint.text);
      const data = JSON.stringify(toConvexError(e).data);
      expect(data).not.toContain("sk_live_");
      expect(data).not.toContain(hint.text);
      expect(e.group).toBe("user:abc");
      expect(e.secretName).toBe("stripe");
    }
  });
});
