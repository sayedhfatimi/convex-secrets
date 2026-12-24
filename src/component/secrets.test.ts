/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { testApp } from "../../test/app.js";
import { buildConfig } from "../client/config.js";
import { Secrets } from "../client/index.js";
import { toBase64 } from "../crypto/bytes.js";
import { envProvider } from "../providers/env/index.js";
import { registerProvider, resetProviders } from "../providers/registry.js";
import { fromConvexError } from "../shared/convexErrors.js";
import { SecretsError } from "../shared/errors.js";
import { MAX_SECRETS_PER_GROUP, MAX_VALUE_BYTES } from "../shared/types.js";
import { api } from "./_generated/api.js";
import schema from "./schema.js";

const key = () => toBase64(crypto.getRandomValues(new Uint8Array(32)));

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", `app:1:${key()},other:1:${key()}`);
});
afterEach(() => {
  vi.unstubAllEnvs();
  resetProviders();
});

/** The test app with the component, and a client on two env keyrings. */
function setup() {
  const app = testApp();
  const secrets = new Secrets(app.component, {
    keyrings: { app: { kek: "env" }, other: { kek: "env" } },
  });
  return { ...app, secrets };
}

/** What a call fails with, as the client throws it, or null when it succeeds. */
async function failure(p: Promise<unknown>): Promise<SecretsError | null> {
  try {
    await p;
    return null;
  } catch (e) {
    if (e instanceof SecretsError) return e;
    throw e;
  }
}

/** A failure's code and message, as plain data an app function can return. */
async function outcome(
  p: Promise<unknown>,
): Promise<{ code: string; message: string }> {
  const e = await failure(p);
  return e === null
    ? { code: "ok", message: "" }
    : { code: e.code, message: e.message };
}

const ref = { tenant: "t1", group: "user:abc" };

describe("secrets on env keyrings", () => {
  test("put then get in a mutation and a query", async () => {
    const { secrets, inAction, inMutation, inQuery } = setup();
    expect(
      await inAction((ctx) =>
        secrets.createGroup(ctx, { ...ref, keyring: "app" }),
      ),
    ).toEqual({ created: true, dekVersion: 1 });

    await inMutation(async (ctx) => {
      await secrets.put(ctx, { ...ref, name: "bybit-key", value: "k-1" });
      await secrets.put(ctx, { ...ref, name: "bybit-secret", value: "s-1" });
      // Read back in the same mutation.
      expect(
        await secrets.get(ctx, { ...ref, name: "bybit-key" }),
      ).toMatchObject({ ok: true, value: "k-1" });
      return null;
    });

    const read = await inQuery(async (ctx) => ({
      key: await secrets.get(ctx, { ...ref, name: "bybit-key" }),
      secret: await secrets.getOrThrow(ctx, { ...ref, name: "bybit-secret" }),
      missing: await secrets.get(ctx, { ...ref, name: "nope" }),
      otherTenant: await secrets.get(ctx, {
        tenant: "t2",
        group: ref.group,
        name: "bybit-key",
      }),
      thrown: await outcome(secrets.getOrThrow(ctx, { ...ref, name: "nope" })),
    }));
    expect(read.key).toEqual({
      ok: true,
      value: "k-1",
      updatedAt: expect.any(Number),
    });
    expect(read.secret).toBe("s-1");
    expect(read.missing).toEqual({ ok: false, reason: "not_found" });
    expect(read.otherTenant).toEqual({ ok: false, reason: "not_found" });
    expect(read.thrown.code).toBe("not_found");
    expect(read.thrown.message).toContain('"nope"');

    // Overwrite, then delete.
    await inMutation(async (ctx) => {
      await secrets.put(ctx, { ...ref, name: "bybit-key", value: "k-2" });
      expect(await secrets.delete(ctx, { ...ref, name: "bybit-secret" })).toBe(
        true,
      );
      expect(await secrets.delete(ctx, { ...ref, name: "bybit-secret" })).toBe(
        false,
      );
      return null;
    });
    expect(
      await inQuery((ctx) => secrets.get(ctx, { ...ref, name: "bybit-key" })),
    ).toMatchObject({ ok: true, value: "k-2" });
    expect(
      await inQuery((ctx) =>
        secrets.get(ctx, { ...ref, name: "bybit-secret" }),
      ),
    ).toEqual({ ok: false, reason: "not_found" });
  });

  test("put in a mutation round-trips", async () => {
    const { secrets, inAction, inMutation } = setup();
    await inAction((ctx) =>
      secrets.createGroup(ctx, { ...ref, keyring: "app" }),
    );
    const value = "ünïcödé 🔑 value with\nnewlines and \u0000 a NUL";
    await inMutation((ctx) =>
      secrets.put(ctx, { ...ref, name: "multi", value }),
    );
    // A ciphertext made in a mutation opens in a later action read.
    const read = await inAction(async (ctx) => ({
      got: await secrets.get(ctx, { ...ref, name: "multi" }),
      thrown: await secrets.getOrThrow(ctx, { ...ref, name: "multi" }),
      missing: await outcome(
        secrets.getOrThrow(ctx, { ...ref, name: "absent" }),
      ),
    }));
    expect(read.got).toMatchObject({ ok: true, value });
    expect(read.thrown).toBe(value);
    expect(read.missing.code).toBe("not_found");
    // And an empty value round-trips too.
    await inMutation((ctx) =>
      secrets.put(ctx, { ...ref, name: "empty", value: "" }),
    );
    expect(
      await inAction((ctx) =>
        secrets.getOrThrow(ctx, { ...ref, name: "empty" }),
      ),
    ).toBe("");
  });

  test("mutation put into missing group is wrong_context", async () => {
    const { secrets, inMutation, inQuery } = setup();
    const [plain, withKeyring] = await inMutation(async (ctx) => [
      await outcome(
        secrets.put(ctx, { ...ref, name: "a", value: "secret-value" }),
      ),
      await outcome(
        secrets.put(ctx, {
          ...ref,
          name: "a",
          value: "secret-value",
          keyring: "app",
        }),
      ),
    ]);
    for (const o of [plain, withKeyring]) {
      expect(o?.code).toBe("wrong_context");
      expect(o?.message).toContain("creating a group needs an action");
      expect(o?.message).not.toContain("secret-value");
    }
    expect(await inQuery((ctx) => secrets.list(ctx, ref))).toEqual([]);
  });

  test("action put with keyring creates the group", async () => {
    const { secrets, inAction, inQuery } = setup();
    const missing = await inAction((ctx) =>
      outcome(secrets.put(ctx, { ...ref, name: "a", value: "v" })),
    );
    expect(missing.code).toBe("not_found");

    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "app" }),
    );
    // Now it exists: no keyring needed, and the same keyring is accepted.
    await inAction(async (ctx) => {
      await secrets.put(ctx, { ...ref, name: "b", value: "v-b" });
      await secrets.put(ctx, {
        ...ref,
        name: "c",
        value: "v-c",
        keyring: "app",
      });
      return null;
    });
    // Another keyring for an existing group is refused.
    const other = await inAction((ctx) =>
      outcome(
        secrets.put(ctx, { ...ref, name: "d", value: "v", keyring: "other" }),
      ),
    );
    expect(other.code).toBe("invalid_argument");
    expect(
      await inAction((ctx) =>
        secrets.createGroup(ctx, { ...ref, keyring: "app" }),
      ),
    ).toEqual({ created: false, dekVersion: 1 });
    const read = await inQuery(async (ctx) => ({
      a: await secrets.getOrThrow(ctx, { ...ref, name: "a" }),
      b: await secrets.getOrThrow(ctx, { ...ref, name: "b" }),
      c: await secrets.getOrThrow(ctx, { ...ref, name: "c" }),
      names: (await secrets.list(ctx, ref)).map((s) => s.name),
    }));
    expect(read).toEqual({
      a: "v-a",
      b: "v-b",
      c: "v-c",
      names: ["a", "b", "c"],
    });
  });

  test("value over 32 KiB and 101st secret are invalid_argument", async () => {
    const { secrets, inAction, inMutation } = setup();
    await inAction((ctx) =>
      secrets.createGroup(ctx, { ...ref, keyring: "app" }),
    );
    const marker = "MARKER-VALUE-";
    const fits = marker + "a".repeat(MAX_VALUE_BYTES - marker.length);
    const over = `${fits}a`;
    // Counted in UTF-8 bytes: 16 385 two-byte characters are 32 770 bytes.
    const wide = marker + "é".repeat(MAX_VALUE_BYTES / 2);
    const sizes = await inMutation(async (ctx) => ({
      fits: await outcome(secrets.put(ctx, { ...ref, name: "v", value: fits })),
      over: await outcome(secrets.put(ctx, { ...ref, name: "v", value: over })),
      wide: await outcome(secrets.put(ctx, { ...ref, name: "v", value: wide })),
    }));
    expect(sizes.fits.code).toBe("ok");
    for (const o of [sizes.over, sizes.wide]) {
      expect(o.code).toBe("invalid_argument");
      expect(o.message).toContain(String(MAX_VALUE_BYTES));
      expect(o.message).not.toContain(marker);
    }
    // The action path refuses it too, before any key is touched.
    const viaAction = await inAction((ctx) =>
      outcome(secrets.put(ctx, { ...ref, name: "v", value: over })),
    );
    expect(viaAction.code).toBe("invalid_argument");
    expect(viaAction.message).not.toContain(marker);

    // Fill the group to the cap (one secret is already there).
    await inMutation(async (ctx) => {
      for (let i = 1; i < MAX_SECRETS_PER_GROUP; i++) {
        await secrets.put(ctx, { ...ref, name: `s${i}`, value: `v${i}` });
      }
      return null;
    });
    const atCap = await inMutation(async (ctx) => ({
      extra: await outcome(
        secrets.put(ctx, { ...ref, name: "one-too-many", value: "x" }),
      ),
      // Overwriting an existing secret is still allowed at the cap.
      overwrite: await outcome(
        secrets.put(ctx, { ...ref, name: "s1", value: "again" }),
      ),
    }));
    expect(atCap.extra.code).toBe("invalid_argument");
    expect(atCap.extra.message).toContain(String(MAX_SECRETS_PER_GROUP));
    expect(atCap.overwrite.code).toBe("ok");
    const viaActionAtCap = await inAction((ctx) =>
      outcome(secrets.put(ctx, { ...ref, name: "one-too-many", value: "x" })),
    );
    expect(viaActionAtCap.code).toBe("invalid_argument");
    // Deleting one makes room again.
    const afterDelete = await inMutation(async (ctx) => {
      await secrets.delete(ctx, { ...ref, name: "s1" });
      return outcome(
        secrets.put(ctx, { ...ref, name: "one-too-many", value: "x" }),
      );
    });
    expect(afterDelete.code).toBe("ok");
  });

  test("hint presets", async () => {
    const { secrets, inAction, inMutation, inQuery } = setup();
    await inAction((ctx) =>
      secrets.createGroup(ctx, { ...ref, keyring: "app" }),
    );
    const value = "re_abcdefgh1234";
    const tooLong = await inMutation(async (ctx) => {
      await secrets.put(ctx, { ...ref, name: "last4", value, hint: "last4" });
      await secrets.put(ctx, { ...ref, name: "first8", value, hint: "first8" });
      await secrets.put(ctx, {
        ...ref,
        name: "text",
        value,
        hint: { text: "Bluesky app password" },
      });
      await secrets.put(ctx, { ...ref, name: "none", value, hint: "none" });
      await secrets.put(ctx, { ...ref, name: "absent", value });
      // A value too short to show part of without showing most of it.
      await secrets.put(ctx, {
        ...ref,
        name: "short",
        value: "abc123",
        hint: "last4",
      });
      return outcome(
        secrets.put(ctx, {
          ...ref,
          name: "long",
          value,
          hint: { text: "x".repeat(65) },
        }),
      );
    });
    expect(tooLong.code).toBe("invalid_argument");
    expect(tooLong.message).toContain("64");
    // From an action too, with the hint made before encryption.
    await inAction((ctx) =>
      secrets.put(ctx, {
        ...ref,
        name: "action",
        value: "🔑🔑🔑🔑tail",
        hint: "last4",
      }),
    );
    const hints = Object.fromEntries(
      (await inQuery((ctx) => secrets.list(ctx, ref))).map((s) => [
        s.name,
        s.hint,
      ]),
    );
    expect(hints).toEqual({
      action: "••••tail",
      absent: undefined,
      first8: "re_abcde••••",
      last4: "••••1234",
      none: undefined,
      short: "••••",
      text: "Bluesky app password",
    });
    // Putting again without a hint clears it.
    await inMutation((ctx) =>
      secrets.put(ctx, { ...ref, name: "last4", value: "re_new_value_9999" }),
    );
    const after = await inQuery((ctx) => secrets.list(ctx, ref));
    expect(after.find((s) => s.name === "last4")?.hint).toBeUndefined();
  });

  test("list never returns values", async () => {
    const { secrets, inAction, inQuery } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "b",
        value: "VALUE-B-0001",
        hint: "last4",
        keyring: "app",
      });
      await secrets.put(ctx, { ...ref, name: "a", value: "VALUE-A-0002" });
      return null;
    });
    const listed = await inQuery((ctx) => secrets.list(ctx, ref));
    expect(listed).toEqual([
      {
        name: "a",
        createdAt: expect.any(Number),
        updatedAt: expect.any(Number),
      },
      {
        name: "b",
        hint: "••••0001",
        createdAt: expect.any(Number),
        updatedAt: expect.any(Number),
      },
    ]);
    const text = JSON.stringify(listed);
    expect(text).not.toContain("VALUE-");
    expect(text).not.toContain("ciphertext");
    expect(
      await inQuery((ctx) => secrets.list(ctx, { group: "missing" })),
    ).toEqual([]);
  });

  test("deleteGroup removes the group for the client", async () => {
    const { secrets, inAction, inMutation, inQuery } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v", keyring: "app" }),
    );
    expect(await inMutation((ctx) => secrets.deleteGroup(ctx, ref))).toBe(true);
    expect(await inMutation((ctx) => secrets.deleteGroup(ctx, ref))).toBe(
      false,
    );
    expect(
      await inQuery((ctx) => secrets.get(ctx, { ...ref, name: "a" })),
    ).toEqual({ ok: false, reason: "not_found" });
  });

  test("names are checked", async () => {
    const { secrets, inAction, inMutation } = setup();
    const bad = await inMutation(async (ctx) => [
      await outcome(secrets.put(ctx, { group: "", name: "a", value: "v" })),
      await outcome(
        secrets.put(ctx, { group: "g", name: "a\u0007b", value: "v" }),
      ),
      await outcome(
        secrets.put(ctx, { tenant: "", group: "g", name: "a", value: "v" }),
      ),
    ]);
    expect(bad.map((o) => o.code)).toEqual([
      "invalid_argument",
      "invalid_argument",
      "invalid_argument",
    ]);
    const badKeyring = await inAction((ctx) =>
      outcome(secrets.createGroup(ctx, { group: "g", keyring: "Not-A-Name" })),
    );
    expect(badKeyring.code).toBe("invalid_argument");
  });

  test("a provider that is not in-transaction is refused before any crypto", async () => {
    const { secrets, inAction, inMutation, inQuery } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v", keyring: "app" }),
    );
    const unwrap = vi.fn(envProvider.unwrap);
    registerProvider("env", { ...envProvider, inTransaction: false, unwrap });
    const viaQuery = await inQuery((ctx) =>
      outcome(secrets.get(ctx, { ...ref, name: "a" })),
    );
    const viaMutation = await inMutation(async (ctx) => [
      await outcome(secrets.get(ctx, { ...ref, name: "a" })),
      await outcome(secrets.put(ctx, { ...ref, name: "b", value: "v" })),
    ]);
    for (const o of [viaQuery, ...viaMutation]) {
      expect(o.code).toBe("wrong_context");
    }
    expect(unwrap).not.toHaveBeenCalled();
    // An action reads it.
    expect(
      await inAction((ctx) => secrets.getOrThrow(ctx, { ...ref, name: "a" })),
    ).toBe("v");
    expect(unwrap).toHaveBeenCalledTimes(1);
    // Listing and deleting need no key, so a transaction may do them.
    expect(
      (await inQuery((ctx) => secrets.list(ctx, ref))).map((s) => s.name),
    ).toEqual(["a"]);
    expect(
      await inMutation((ctx) => secrets.delete(ctx, { ...ref, name: "a" })),
    ).toBe(true);
  });
});

describe("rows in the table", () => {
  test("row swapped in the table fails as integrity", async () => {
    const t = convexTest(schema, import.meta.glob("./**/*.ts"));
    const built = await buildConfig({ keyrings: { app: { kek: "env" } } });
    const cfg = { config: built.config, hash: built.hash };
    const put = (group: string, name: string, value: string, tenant?: string) =>
      t.action(api.secrets.putAction, {
        ...cfg,
        ...(tenant === undefined ? {} : { tenant }),
        group,
        name,
        value,
        keyring: "app",
      });
    await put("g", "a", "value-a", "t1");
    await put("g", "b", "value-b", "t1");
    await put("g", "a", "value-a-untenanted");
    const code = async (p: Promise<unknown>) => {
      try {
        await p;
        return "ok";
      } catch (e) {
        const s = fromConvexError(e);
        if (s instanceof SecretsError) return s.code;
        throw e;
      }
    };
    const read = async (group: string, name: string, tenant?: string) => {
      const args = {
        ...(tenant === undefined ? {} : { tenant }),
        group,
        name,
      };
      return [
        await code(t.query(api.secrets.get, args)),
        await code(t.action(api.secrets.getAction, { ...cfg, ...args })),
      ];
    };
    expect(await read("g", "b", "t1")).toEqual(["ok", "ok"]);

    // Copy a's ciphertext into b's row: same group, same DEK, another name.
    const rows = await t.run((ctx) => ctx.db.query("secrets").collect());
    const groups = await t.run((ctx) => ctx.db.query("groups").collect());
    const tenanted = groups.find((g) => g.tenant === "t1");
    const of = (groupId: unknown, name: string) =>
      rows.find((r) => r.groupId === groupId && r.name === name);
    const a = of(tenanted?._id, "a");
    const b = of(tenanted?._id, "b");
    if (a === undefined || b === undefined) throw new Error("rows missing");
    await t.run((ctx) => ctx.db.patch(b._id, { ciphertext: a.ciphertext }));
    expect(await read("g", "b", "t1")).toEqual(["integrity", "integrity"]);

    // Copy the tenant's ciphertext into the untenanted group's row of the
    // same name: another group, another DEK.
    const untenanted = groups.find((g) => g.tenant === undefined);
    const ua = of(untenanted?._id, "a");
    if (ua === undefined) throw new Error("row missing");
    await t.run((ctx) => ctx.db.patch(ua._id, { ciphertext: a.ciphertext }));
    expect(await read("g", "a")).toEqual(["integrity", "integrity"]);

    // Swap a group's wrapped DEK for another's: it fails to unwrap.
    if (tenanted === undefined || untenanted === undefined) {
      throw new Error("groups missing");
    }
    await t.run((ctx) =>
      ctx.db.patch(tenanted._id, { wrappedDek: untenanted.wrappedDek }),
    );
    expect(await read("g", "a", "t1")).toEqual(["integrity", "integrity"]);
  });
});
