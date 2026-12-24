import { afterEach, describe, expect, test } from "vitest";
import { toBase64 } from "../../crypto/bytes.js";
import { SecretsError } from "../../shared/errors.js";
import type { KekRef } from "../../shared/types.js";
import { providerFor, registerProvider, resetProviders } from "../registry.js";
import type { KekProvider, ProviderContext } from "../types.js";
import { envProvider } from "./index.js";

const key = (fill: number) => toBase64(new Uint8Array(32).fill(fill));
const ONE = key(0xfb);
const TWO = key(0xfe);
const V1 = `users:1:${ONE}`;
const BOTH = `users:2:${TWO},users:1:${ONE}`;
const b = { tenant: "t1", group: "user:abc", keyring: "users" };

const context = (raw: string | undefined): ProviderContext => ({
  keyring: "users",
  decl: { kek: "env" },
  now: () => 0,
  sleep: async () => {},
  keks: () => raw,
});

async function failure(p: Promise<unknown>): Promise<SecretsError> {
  const e = await p.then(
    () => {
      throw new Error("expected a rejection");
    },
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(SecretsError);
  const err = e as SecretsError;
  const text = `${err.message} ${JSON.stringify({ ...err })}`;
  for (const s of [ONE, TWO]) expect(text).not.toContain(s);
  return err;
}

describe("envProvider", () => {
  test("runs in a transaction", () => {
    expect(envProvider.inTransaction).toBe(true);
  });

  test("new wraps use the highest version", async () => {
    const pc = context(BOTH);
    const made = await envProvider.generate(pc, b);
    expect(made.kek).toEqual({ kind: "env", version: 2 });
    expect(made.dek).toHaveLength(32);
    expect(await envProvider.unwrap(pc, b, made)).toEqual(made.dek);
    const again = await envProvider.wrap(pc, b, made.dek);
    expect(again.kek).toEqual({ kind: "env", version: 2 });
    expect(await envProvider.unwrap(pc, b, again)).toEqual(made.dek);
  });

  test("old version still unwraps", async () => {
    const old = await envProvider.generate(context(V1), b);
    expect(old.kek).toEqual({ kind: "env", version: 1 });
    expect(await envProvider.unwrap(context(BOTH), b, old)).toEqual(old.dek);
  });

  test("missing version is key_unavailable", async () => {
    const made = await envProvider.generate(context(BOTH), b);
    const e = await failure(envProvider.unwrap(context(V1), b, made));
    expect(e.code).toBe("key_unavailable");
    expect(e.message).toBe('SECRETS_KEKS has no key "users" version 2');
    expect(e).toMatchObject(b);

    const other = await failure(
      envProvider.unwrap(context(`system:1:${ONE}`), b, made),
    );
    expect(other.message).toBe('SECRETS_KEKS has no key "users" version 2');
  });

  test("a keyring with no key cannot wrap", async () => {
    const pc = context(`system:1:${ONE}`);
    for (const call of [
      () => envProvider.generate(pc, b),
      () => envProvider.wrap(pc, b, new Uint8Array(32)),
    ]) {
      const e = await failure(call());
      expect(e.code).toBe("key_unavailable");
      expect(e.message).toBe('SECRETS_KEKS has no key for keyring "users"');
      expect(e.keyring).toBe("users");
    }
  });

  test("unset variable is key_unavailable naming SECRETS_KEKS", async () => {
    const noSeam = { ...context(undefined), keks: undefined };
    for (const pc of [context(undefined), noSeam]) {
      const e = await failure(envProvider.generate(pc, b));
      expect(e.code).toBe("key_unavailable");
      expect(e.message).toBe("SECRETS_KEKS is not set");
    }
  });

  test("unwrap with the variable unset names it and the group", async () => {
    const made = await envProvider.generate(context(V1), b);
    const e = await failure(envProvider.unwrap(context(undefined), b, made));
    expect(e.code).toBe("key_unavailable");
    expect(e.message).toBe("SECRETS_KEKS is not set");
    expect(e).toMatchObject(b);
  });

  test("a malformed entry keeps its own keyring and names the group", async () => {
    const pc = context(`${V1},system:1:short`);
    const made = await envProvider.generate(context(V1), b);
    for (const call of [
      () => envProvider.generate(pc, b),
      () => envProvider.wrap(pc, b, made.dek),
      () => envProvider.unwrap(pc, b, made),
    ]) {
      const e = await failure(call());
      expect(e.code).toBe("invalid_argument");
      expect(e).toMatchObject({ ...b, keyring: "system" });
    }
  });

  test("a data key wrapped by another kind of holder is integrity", async () => {
    const made = await envProvider.generate(context(V1), b);
    const e = await failure(
      envProvider.unwrap(context(V1), b, {
        wrappedDek: made.wrappedDek,
        kek: { kind: "other" } as unknown as KekRef,
      }),
    );
    expect(e.code).toBe("integrity");
    expect(e).toMatchObject(b);
  });

  test("check reports the versions present and a round trip", async () => {
    expect(await envProvider.check(context(BOTH))).toEqual({
      keyring: "users",
      kind: "env",
      ok: true,
      versions: [1, 2],
      steps: [
        { step: "keks present", ok: true },
        { step: "versions", ok: true, detail: "1, 2" },
        { step: "round trip", ok: true },
      ],
    });
  });

  test("a group needs a missing version unless its own is present", async () => {
    const report = await envProvider.check(context(BOTH));
    const needs = envProvider.missing?.(report);
    expect(needs).toBeTypeOf("function");
    expect(needs?.({ kind: "env", version: 2 })).toBe(false);
    expect(needs?.({ kind: "env", version: 3 })).toBe(true);
    const none = await envProvider.check(context(undefined));
    expect(envProvider.missing?.(none)?.({ kind: "env", version: 1 })).toBe(
      true,
    );
  });

  test("check reports why keys are not present", async () => {
    for (const [raw, detail] of [
      [undefined, "key_unavailable: SECRETS_KEKS is not set"],
      [
        `system:1:${ONE}`,
        'key_unavailable: SECRETS_KEKS has no key for keyring "users"',
      ],
      [
        "users:1:short",
        'invalid_argument: SECRETS_KEKS entry 1 (keyring "users"): the key must be standard base64 of 32 bytes',
      ],
    ] as const) {
      expect(await envProvider.check(context(raw))).toEqual({
        keyring: "users",
        kind: "env",
        ok: false,
        versions: [],
        steps: [{ step: "keks present", ok: false, detail }],
      });
    }
  });
});

describe("registry", () => {
  afterEach(resetProviders);

  test("env is registered by default", () => {
    expect(providerFor("env")).toBe(envProvider);
  });

  test("a registered provider replaces it until reset", () => {
    const fake: KekProvider = { ...envProvider, inTransaction: false };
    registerProvider("env", fake);
    expect(providerFor("env")).toBe(fake);
    resetProviders();
    expect(providerFor("env")).toBe(envProvider);
  });
});
