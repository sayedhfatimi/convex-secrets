/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { testApp } from "../../test/app.js";
import { Secrets } from "../client/index.js";
import { toBase64 } from "../crypto/bytes.js";
import { SecretsError } from "../shared/errors.js";
import { MAX_BATCH } from "../shared/types.js";
import schema from "./schema.js";

const key = () => toBase64(crypto.getRandomValues(new Uint8Array(32)));

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", `app:1:${key()}`);
  vi.useFakeTimers({ toFake: ["Date"] });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

function setup() {
  const app = testApp();
  const secrets = new Secrets(app.component, {
    keyrings: { app: { kek: "env" } },
  });
  return { ...app, secrets };
}

describe("events", () => {
  test("events page newest first and filter by tenant and by group", async () => {
    const { secrets, inAction, inMutation, inQuery } = setup();
    const made = [
      { tenant: "t1", group: "a" },
      { tenant: "t1", group: "b" },
      { tenant: "t2", group: "a" },
      { group: "a" },
    ];
    for (const [i, ref] of made.entries()) {
      vi.setSystemTime(1000 + i);
      await inAction((ctx) =>
        secrets.createGroup(ctx, { ...ref, keyring: "app" }),
      );
    }
    vi.setSystemTime(2000);
    await inMutation((ctx) =>
      secrets.put(ctx, {
        tenant: "t1",
        group: "a",
        name: "n",
        value: "the-value",
      }),
    );

    const list = (args: Parameters<Secrets["events"]>[1]) =>
      inQuery((ctx) => secrets.events(ctx, args));
    const where = (p: Awaited<ReturnType<typeof list>>) =>
      p.page.map((e) => [e.at, e.kind, e.tenant ?? null, e.group]);

    const all = await list({});
    expect(where(all)).toEqual([
      [2000, "put", "t1", "a"],
      [1003, "group_created", null, "a"],
      [1002, "group_created", "t2", "a"],
      [1001, "group_created", "t1", "b"],
      [1000, "group_created", "t1", "a"],
    ]);
    expect(all.isDone).toBe(true);
    // The public shape only: no document fields, and never a value.
    expect(all.page[0]).toEqual({
      at: 2000,
      kind: "put",
      tenant: "t1",
      group: "a",
      name: "n",
      keyring: "app",
    });
    expect(JSON.stringify(all)).not.toContain("the-value");

    expect(where(await list({ tenant: "t1" }))).toEqual([
      [2000, "put", "t1", "a"],
      [1001, "group_created", "t1", "b"],
      [1000, "group_created", "t1", "a"],
    ]);
    expect(where(await list({ tenant: "t1", group: "a" }))).toEqual([
      [2000, "put", "t1", "a"],
      [1000, "group_created", "t1", "a"],
    ]);
    // A group with no tenant is the single-tenant group of that name.
    expect(where(await list({ group: "a" }))).toEqual([
      [1003, "group_created", null, "a"],
    ]);

    const first = await list({ limit: 2 });
    expect(first.page.map((e) => e.at)).toEqual([2000, 1003]);
    expect(first.isDone).toBe(false);
    const rest = await list({ limit: 200, cursor: first.cursor });
    expect(rest.page.map((e) => e.at)).toEqual([1002, 1001, 1000]);
    expect(rest.isDone).toBe(true);
  });

  test("events defaults to 50 a page and refuses a limit outside 1-200", async () => {
    const t = convexTest(schema, import.meta.glob("./**/*.ts"));
    await t.run(async (ctx) => {
      for (let at = 0; at < 60; at++) {
        await ctx.db.insert("events", { at, kind: "put" });
      }
    });
    const { api } = await import("./_generated/api.js");
    expect((await t.query(api.events.events, {})).page).toHaveLength(50);
    for (const limit of [0, -1, 1.5, 201, Number.NaN]) {
      await expect(t.query(api.events.events, { limit })).rejects.toThrow(
        /limit/,
      );
    }
    const { secrets, inQuery } = setup();
    const refused = await inQuery(async (ctx) => {
      try {
        await secrets.events(ctx, { limit: 201 });
        return "ok";
      } catch (e) {
        return e instanceof SecretsError ? e.code : "other";
      }
    });
    expect(refused).toBe("invalid_argument");
  });

  test("prune deletes in batches", async () => {
    const t = convexTest(schema, import.meta.glob("./**/*.ts"));
    const { api } = await import("./_generated/api.js");
    await t.run(async (ctx) => {
      for (let at = 0; at < MAX_BATCH + 3; at++) {
        await ctx.db.insert("events", { at, kind: "put" });
      }
    });
    const before = MAX_BATCH + 1;
    const prune = () => t.mutation(api.events.pruneEvents, { before });
    expect(await prune()).toEqual({ deleted: MAX_BATCH, more: true });
    expect(await prune()).toEqual({ deleted: 1, more: false });
    expect(await prune()).toEqual({ deleted: 0, more: false });
    const left = await t.run((ctx) => ctx.db.query("events").collect());
    // `at === before` is kept.
    expect(left.map((e) => e.at)).toEqual([before, before + 1]);
    await expect(
      t.mutation(api.events.pruneEvents, { before: Number.NaN }),
    ).rejects.toThrow(/before/);
  });
});
