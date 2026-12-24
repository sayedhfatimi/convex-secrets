/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { buildConfig } from "../client/config.js";
import { toBase64 } from "../crypto/bytes.js";
import { envProvider } from "../providers/env/index.js";
import { registerProvider, resetProviders } from "../providers/registry.js";
import { fromConvexError } from "../shared/convexErrors.js";
import { SecretsError } from "../shared/errors.js";
import { api, internal } from "./_generated/api.js";
import schema from "./schema.js";

const modules = import.meta.glob("./**/*.ts");
const key = () => toBase64(crypto.getRandomValues(new Uint8Array(32)));

let keks = "";
beforeEach(() => {
  keks = `app:1:${key()},other:1:${key()}`;
  vi.stubEnv("SECRETS_KEKS", keks);
});
afterEach(() => {
  vi.unstubAllEnvs();
  resetProviders();
});

/** The component on its own, with two env keyrings recorded by hash. */
async function setup() {
  const t = convexTest(schema, modules);
  const built = await buildConfig({
    keyrings: { app: { kek: "env" }, other: { kek: "env" } },
  });
  const cfg = { config: built.config, hash: built.hash };
  return { t, cfg };
}

/** The `SecretsError` a call fails with (as the client would rebuild it). */
async function failure(p: Promise<unknown>): Promise<SecretsError> {
  const e = await p.then(
    () => {
      throw new Error("expected a rejection");
    },
    (err: unknown) => err,
  );
  const s = fromConvexError(e);
  if (!(s instanceof SecretsError)) throw e;
  return s;
}

describe("groups", () => {
  test("createGroup twice keeps one DEK", async () => {
    const { t, cfg } = await setup();
    const first = await t.action(api.groups.create, {
      ...cfg,
      tenant: "t1",
      group: "user:abc",
      keyring: "app",
    });
    expect(first).toEqual({ created: true, dekVersion: 1 });
    const before = await t.run((ctx) => ctx.db.query("groups").collect());
    expect(before).toHaveLength(1);

    const second = await t.action(api.groups.create, {
      ...cfg,
      tenant: "t1",
      group: "user:abc",
      keyring: "app",
    });
    expect(second).toEqual({ created: false, dekVersion: 1 });

    // A create that lost the race (the row appeared after its read): its new
    // DEK is discarded and the existing row kept.
    const raced = await t.mutation(internal.groups.insert, {
      ...cfg,
      calledAt: Date.now(),
      tenant: "t1",
      group: "user:abc",
      keyring: "app",
      wrappedDek: "not-the-real-one",
      kek: { kind: "env", version: 1 },
    });
    expect(raced).toEqual({ created: false, dekVersion: 1 });

    const after = await t.run((ctx) => ctx.db.query("groups").collect());
    expect(after).toHaveLength(1);
    expect(after[0]?.wrappedDek).toBe(before[0]?.wrappedDek);
    expect(after[0]).toMatchObject({
      tenant: "t1",
      group: "user:abc",
      keyring: "app",
      dekVersion: 1,
      revision: 0,
      secretCount: 0,
      kek: { kind: "env", version: 1 },
    });

    // The same group name without a tenant is another group.
    const untenanted = await t.action(api.groups.create, {
      ...cfg,
      group: "user:abc",
      keyring: "app",
    });
    expect(untenanted).toEqual({ created: true, dekVersion: 1 });
    // The config was recorded once, by its hash.
    const configs = await t.run((ctx) => ctx.db.query("configs").collect());
    expect(configs.map((c) => c.hash)).toEqual([cfg.hash]);
  });

  test("createGroup with another keyring is invalid_argument", async () => {
    const { t, cfg } = await setup();
    await t.action(api.groups.create, { ...cfg, group: "g", keyring: "app" });
    const e = await failure(
      t.action(api.groups.create, { ...cfg, group: "g", keyring: "other" }),
    );
    expect(e.code).toBe("invalid_argument");
    expect(e.message).toMatch(/"app"/);
    expect(e.group).toBe("g");
    // Racing in through the insert mutation is refused the same way.
    const raced = await failure(
      t.mutation(internal.groups.insert, {
        ...cfg,
        calledAt: Date.now(),
        group: "g",
        keyring: "other",
        wrappedDek: "x",
        kek: { kind: "env", version: 1 },
      }),
    );
    expect(raced.code).toBe("invalid_argument");
    // An undeclared keyring is refused before any key is made.
    const undeclared = await failure(
      t.action(api.groups.create, { ...cfg, group: "h", keyring: "nope" }),
    );
    expect(undeclared.code).toBe("invalid_argument");
    expect(undeclared.keyring).toBe("nope");
    const rows = await t.run((ctx) => ctx.db.query("groups").collect());
    expect(rows.map((r) => [r.group, r.keyring])).toEqual([["g", "app"]]);
  });

  test("a new DEK is zeroed when its insert throws", async () => {
    const { t, cfg } = await setup();
    // A group under "other" appears between the create's read and its
    // insert (written by the provider here), so the insert refuses.
    const made: Uint8Array[] = [];
    registerProvider("env", {
      ...envProvider,
      async generate(pc, b) {
        const out = await envProvider.generate(pc, b);
        made.push(out.dek);
        await t.run(async (ctx) => {
          await ctx.db.insert("groups", {
            group: b.group,
            keyring: "other",
            dekVersion: 1,
            revision: 0,
            secretCount: 0,
            wrappedDek: "raced",
            kek: { kind: "env", version: 1 },
            createdAt: 0,
            updatedAt: 0,
          });
        });
        return out;
      },
    });
    const e = await failure(
      t.action(api.groups.create, { ...cfg, group: "g", keyring: "app" }),
    );
    expect(e.code).toBe("invalid_argument");
    // The DEK made for the losing create was zeroed before the error left.
    expect(made).toHaveLength(1);
    expect(made[0]?.every((x) => x === 0)).toBe(true);
  });

  test("deleteGroup removes secrets and dek", async () => {
    const { t, cfg } = await setup();
    for (const name of ["a", "b"]) {
      await t.action(api.secrets.putAction, {
        ...cfg,
        tenant: "t1",
        group: "g",
        name,
        value: `value-${name}`,
        keyring: "app",
      });
    }
    // Another group's secret stays.
    await t.action(api.secrets.putAction, {
      ...cfg,
      group: "keep",
      name: "a",
      value: "kept",
      keyring: "app",
    });
    expect(
      await t.mutation(api.groups.delete, { tenant: "t1", group: "g" }),
    ).toBe(true);
    const groups = await t.run((ctx) => ctx.db.query("groups").collect());
    expect(groups.map((g) => g.group)).toEqual(["keep"]);
    const secrets = await t.run((ctx) => ctx.db.query("secrets").collect());
    expect(secrets).toHaveLength(1);
    expect(secrets[0]?.groupId).toBe(groups[0]?._id);

    expect(
      await t.mutation(api.groups.delete, { tenant: "t1", group: "g" }),
    ).toBe(false);
    expect(
      await t.query(api.secrets.get, { tenant: "t1", group: "g", name: "a" }),
    ).toEqual({ ok: false, reason: "not_found" });
    // A new group of that name gets a new DEK: nothing old reads under it.
    await t.action(api.groups.create, {
      ...cfg,
      tenant: "t1",
      group: "g",
      keyring: "app",
    });
    expect(
      await t.query(api.secrets.list, { tenant: "t1", group: "g" }),
    ).toEqual([]);
  });

  test("events recorded for put, delete, group create and delete, with no value", async () => {
    const { t, cfg } = await setup();
    const VALUE = "sk-live-event-value-QZXW";
    await t.action(api.groups.create, {
      ...cfg,
      tenant: "t1",
      group: "g",
      keyring: "app",
    });
    await t.mutation(api.secrets.putMutation, {
      tenant: "t1",
      group: "g",
      name: "api-key",
      value: VALUE,
      hint: "last4",
    });
    await t.action(api.secrets.putAction, {
      ...cfg,
      tenant: "t1",
      group: "g",
      name: "other",
      value: VALUE,
    });
    expect(
      await t.mutation(api.secrets.delete, {
        tenant: "t1",
        group: "g",
        name: "api-key",
      }),
    ).toBe(true);
    // Deleting nothing records nothing.
    expect(
      await t.mutation(api.secrets.delete, {
        tenant: "t1",
        group: "g",
        name: "api-key",
      }),
    ).toBe(false);
    expect(
      await t.mutation(api.groups.delete, { tenant: "t1", group: "g" }),
    ).toBe(true);
    // A failed put records nothing.
    await failure(
      t.mutation(api.secrets.putMutation, {
        group: "missing",
        name: "x",
        value: VALUE,
      }),
    );

    const events = await t.run((ctx) =>
      ctx.db.query("events").withIndex("by_at").collect(),
    );
    const at = { tenant: "t1", group: "g", keyring: "app" };
    expect(
      events.map(({ _id, _creationTime, at: when, ...rest }) => {
        expect(typeof when).toBe("number");
        return rest;
      }),
    ).toEqual([
      { kind: "group_created", ...at },
      { kind: "put", ...at, name: "api-key" },
      { kind: "put", ...at, name: "other" },
      { kind: "delete", ...at, name: "api-key" },
      { kind: "group_deleted", ...at },
    ]);
    const text = JSON.stringify(events);
    expect(text).not.toContain(VALUE);
    expect(text).not.toContain("QZXW");
    for (const entry of keks.split(",")) {
      expect(text).not.toContain(entry.split(":")[2]);
    }
  });

  test("deleteGroup with a drifted secretCount leaves no secret behind", async () => {
    const { t, cfg } = await setup();
    await t.action(api.groups.create, { ...cfg, group: "g", keyring: "app" });
    // 150 rows the count never saw: more than the cap, fewer than a page.
    await t.run(async (ctx) => {
      const row = await ctx.db.query("groups").first();
      if (row === null) throw new Error("group missing");
      for (let i = 0; i < 150; i++) {
        await ctx.db.insert("secrets", {
          groupId: row._id,
          name: `s${i}`,
          ciphertext: "x",
          createdAt: 0,
          updatedAt: 0,
        });
      }
    });
    expect(await t.mutation(api.groups.delete, { group: "g" })).toBe(true);
    expect(await t.run((ctx) => ctx.db.query("secrets").collect())).toEqual([]);
    expect(await t.run((ctx) => ctx.db.query("groups").collect())).toEqual([]);
  });

  test("deleteGroup refuses more secrets than one mutation can delete", async () => {
    const { t, cfg } = await setup();
    await t.action(api.groups.create, { ...cfg, group: "g", keyring: "app" });
    await t.run(async (ctx) => {
      const row = await ctx.db.query("groups").first();
      if (row === null) throw new Error("group missing");
      for (let i = 0; i < 499; i++) {
        await ctx.db.insert("secrets", {
          groupId: row._id,
          name: `s${i}`,
          ciphertext: "x",
          createdAt: 0,
          updatedAt: 0,
        });
      }
    });
    const e = await failure(t.mutation(api.groups.delete, { group: "g" }));
    expect(e.code).toBe("invalid_argument");
    expect(e.group).toBe("g");
    // Nothing was deleted: no secret is left pointing at a missing group.
    expect(
      await t.run((ctx) => ctx.db.query("secrets").collect()),
    ).toHaveLength(499);
    expect(await t.run((ctx) => ctx.db.query("groups").collect())).toHaveLength(
      1,
    );
  });
});

describe("action paths and the config", () => {
  test("an undeclared keyring is invalid_argument on the action path", async () => {
    const { t, cfg } = await setup();
    await t.action(api.secrets.putAction, {
      ...cfg,
      tenant: "t1",
      group: "g",
      name: "a",
      value: "v",
      keyring: "app",
    });
    // A config that no longer declares "app".
    const built = await buildConfig({ keyrings: { other: { kek: "env" } } });
    const without = { config: built.config, hash: built.hash };
    const ref = { tenant: "t1", group: "g", name: "a" };
    for (const call of [
      t.action(api.secrets.getAction, { ...without, ...ref }),
      t.action(api.secrets.putAction, { ...without, ...ref, value: "w" }),
    ]) {
      const e = await failure(call);
      expect(e.code).toBe("invalid_argument");
      expect(e.message).toBe('keyring "app" is not declared');
      expect(e.keyring).toBe("app");
      expect(e.tenant).toBe("t1");
      expect(e.group).toBe("g");
    }
    // The value is unchanged.
    expect(await t.query(api.secrets.get, ref)).toMatchObject({
      ok: true,
      value: "v",
    });
  });

  test("a keyring declared with another kind is invalid_argument", async () => {
    const { t, cfg } = await setup();
    await t.action(api.secrets.putAction, {
      ...cfg,
      group: "g",
      name: "a",
      value: "v",
      keyring: "app",
    });
    // "app" redeclared as a KMS keyring: the group was wrapped by an env KEK.
    const redeclared = {
      config: {
        keyrings: {
          app: {
            kek: "aws-kms" as const,
            keyId:
              "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            credentials: { kind: "query" as const, handle: "unused" },
          },
        },
      },
      hash: "redeclared",
    };
    const ref = { group: "g", name: "a" };
    for (const call of [
      t.action(api.secrets.getAction, { ...redeclared, ...ref }),
      t.action(api.secrets.putAction, { ...redeclared, ...ref, value: "w" }),
    ]) {
      const e = await failure(call);
      expect(e.code).toBe("invalid_argument");
      expect(e.keyring).toBe("app");
      expect(e.group).toBe("g");
      expect(e.message).toContain('"aws-kms"');
      expect(e.message).toContain('"env"');
    }
  });
});
