/// <reference types="vite/client" />
import type { GenericMutationCtx } from "convex/server";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { script, TEST_KEY_ID, TEST_SECRET } from "../../test/app/script.js";
import {
  credentialsAction,
  credentialsQuery,
  testApp,
} from "../../test/app.js";
import { buildConfig } from "../client/config.js";
import { Secrets } from "../client/index.js";
import { fromBase64, toBase64 } from "../crypto/bytes.js";
import { wrapDek } from "../crypto/envelope.js";
import { openSealed } from "../envelope.js";
import { createKmsProvider } from "../providers/aws-kms/index.js";
import { envProvider } from "../providers/env/index.js";
import {
  createFakeKms,
  type FakeKms,
  fakeKmsProvider,
} from "../providers/fake-kms.js";
import { registerProvider, resetProviders } from "../providers/registry.js";
import { fromConvexError } from "../shared/convexErrors.js";
import type { KeyringDecl, SecretsOptions } from "../shared/convexTypes.js";
import { SecretsError } from "../shared/errors.js";
import { MAX_UNAVAILABLE_LISTED, ROTATION_PAGE } from "../shared/types.js";
import { api, internal } from "./_generated/api.js";
import schema from "./schema.js";

const componentModules = import.meta.glob("./**/*.ts");

/**
 * KEK rotation (a paged job on the scheduler), DEK rotation and moves
 * between keyrings, through the client in the test app.
 */

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const NEXT_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/0987dcba-09fe-87dc-65ba-ab0987654321";
const TENANT_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef";
const WEST_ARN =
  "arn:aws:kms:us-west-2:111122223333:key/5555aaaa-55aa-55aa-55aa-5555aaaa5555";

const ref = { tenant: "t1", group: "user:abc" };

/** Env KEKs by keyring and version, as `SECRETS_KEKS` holds them. */
const KEKS = {
  v1: crypto.getRandomValues(new Uint8Array(32)),
  v2: crypto.getRandomValues(new Uint8Array(32)),
  v3: crypto.getRandomValues(new Uint8Array(32)),
};
const keks = (...versions: (1 | 2 | 3)[]) =>
  versions.map((v) => `app:${v}:${toBase64(KEKS[`v${v}`])}`).join(",");

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubEnv("SECRETS_KEKS", keks(1));
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  resetProviders();
});

const kms = (
  keyId: string,
  credentials: Extract<KeyringDecl, { kek: "aws-kms" }>["credentials"] = {
    query: credentialsQuery,
  },
  releasable = false,
): KeyringDecl => ({ kek: "aws-kms", keyId, credentials, releasable });

type App = ReturnType<typeof testApp>;

/** Env keyring `app` (releasable), KMS keyrings `vault` (`keyId`) and `jobs`. */
const options = (keyId = ARN, jobsKey = ARN) => ({
  keyrings: {
    app: { kek: "env", releasable: true } as KeyringDecl,
    vault: kms(keyId, { query: credentialsQuery }, true),
    jobs: kms(jobsKey, { action: credentialsAction }),
  },
});

/** A client with `options(keyId, jobsKey)`. */
const client = (component: App["component"], keyId = ARN, jobsKey = ARN) =>
  new Secrets(component, options(keyId, jobsKey));

function setup() {
  const app = testApp();
  const fake = createFakeKms({ keys: [ARN, NEXT_ARN, TENANT_ARN, WEST_ARN] });
  install(fake);
  return { ...app, fake, secrets: client(app.component) };
}

function install(fake: FakeKms): void {
  registerProvider("aws-kms", fakeKmsProvider(fake, { random: () => 0 }));
}

/** Runs every scheduled function (the rotation pages) to the end. */
async function runJobs(t: App["t"]): Promise<void> {
  await t.finishAllScheduledFunctions(vi.runAllTimers);
}

async function outcome(p: Promise<unknown>) {
  try {
    await p;
    return { code: "ok", message: "" };
  } catch (e) {
    if (!(e instanceof SecretsError)) throw e;
    return {
      code: e.code,
      message: e.message,
      ...(e.keyring === undefined ? {} : { keyring: e.keyring }),
    };
  }
}

type GroupRow = {
  _id: string;
  tenant?: string;
  group: string;
  keyring: string;
  dekVersion: number;
  revision: number;
  wrappedDek: string;
  kek: { kind: string; version?: number; keyArn?: string };
};

const inComponent = <T>(
  t: App["t"],
  fn: (ctx: GenericMutationCtx<never>) => Promise<T>,
) =>
  (
    t as unknown as {
      runInComponent: (
        path: string,
        fn: (ctx: GenericMutationCtx<never>) => Promise<T>,
      ) => Promise<T>;
    }
  ).runInComponent("secrets", fn);

/** Every row of the component's tables. */
async function tables(t: App["t"]) {
  return await inComponent(t, async (ctx) => {
    const db = ctx.db as unknown as {
      query: (table: string) => { collect: () => Promise<unknown[]> };
    };
    return {
      groups: (await db.query("groups").collect()) as GroupRow[],
      secrets: (await db.query("secrets").collect()) as {
        name: string;
        ciphertext: string;
      }[],
      events: (await db.query("events").collect()) as {
        kind: string;
        tenant?: string;
        group?: string;
        keyring?: string;
      }[],
      jobs: await db.query("jobs").collect(),
    };
  });
}

const groupOf = async (t: App["t"], tenant: string | undefined, g: string) =>
  (await tables(t)).groups.find((r) => r.tenant === tenant && r.group === g);

/**
 * Inserts `n` empty groups of env keyring `app` wrapped under KEK version
 * `version`, straight into the table (no action a group).
 */
async function seed(
  t: App["t"],
  n: number,
  version: 1 | 2 | 3,
  prefix = "g",
): Promise<void> {
  const rows: Record<string, unknown>[] = [];
  for (let i = 0; i < n; i++) {
    const group = `${prefix}-${String(i).padStart(4, "0")}`;
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const b = { group, keyring: "app" };
    rows.push({
      group,
      keyring: "app",
      dekVersion: 1,
      revision: 0,
      secretCount: 0,
      wrappedDek: await wrapDek(KEKS[`v${version}`], b, version, dek),
      kek: { kind: "env" as const, version },
      createdAt: 0,
      updatedAt: 0,
    });
  }
  await inComponent(t, async (ctx) => {
    const db = ctx.db as unknown as {
      insert: (table: string, row: unknown) => Promise<unknown>;
    };
    for (const row of rows) await db.insert("groups", row);
  });
}

const ops = (fake: FakeKms) => fake.calls.map((c) => [c.op, c.keyId]);

describe("KEK rotation", () => {
  test("kek rotation keeps the dek", async () => {
    const { t, secrets, inAction, inMutation, inQuery } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "app",
      });
      await secrets.put(ctx, { ...ref, name: "b", value: "v-b" });
    });
    const released = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    const before = await groupOf(t, ref.tenant, ref.group);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    await runJobs(t);
    const after = await groupOf(t, ref.tenant, ref.group);
    expect(after?.kek).toEqual({ kind: "env", version: 2 });
    expect(after?.wrappedDek).not.toBe(before?.wrappedDek);
    // The DEK and the values are unchanged: the released key still opens.
    expect(after?.dekVersion).toBe(1);
    const sealed = await inQuery((ctx) => secrets.sealed(ctx, ref));
    if (sealed === null) throw new Error("sealed");
    expect(await openSealed(released, sealed)).toEqual({ a: "v-a", b: "v-b" });
    // Readable without version 1 now.
    vi.stubEnv("SECRETS_KEKS", keks(2));
    expect(
      await inQuery((ctx) => secrets.getOrThrow(ctx, { ...ref, name: "a" })),
    ).toBe("v-a");
    expect(
      (await tables(t)).events.filter((e) => e.kind === "kek_rotated"),
    ).toEqual([expect.objectContaining({ ...ref, keyring: "app" })]);
    expect(await inQuery((ctx) => secrets.job(ctx, { jobId }))).toMatchObject({
      id: jobId,
      kind: "rotateKek",
      keyring: "app",
      done: 1,
      unavailableCount: 0,
      finished: true,
    });
  });

  test("rotation pages over 250 groups", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    await seed(t, 250, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    await runJobs(t);
    const { groups, events, jobs } = await tables(t);
    expect(groups).toHaveLength(250);
    expect(groups.every((g) => g.kek.version === 2)).toBe(true);
    expect(events.filter((e) => e.kind === "kek_rotated")).toHaveLength(250);
    expect(jobs).toHaveLength(1);
    const job = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(job).toMatchObject({ done: 250, finished: true });
    expect(job?.finishedAt).toEqual(expect.any(Number));
    expect(ROTATION_PAGE).toBe(100);
    // Every group opens under version 2 alone.
    vi.stubEnv("SECRETS_KEKS", keks(2));
    for (const g of [groups[0], groups[149], groups[249]]) {
      const dek = await envProvider.unwrap(
        {
          keyring: "app",
          decl: { kek: "env" },
          now: Date.now,
          sleep: async () => {},
          keks: () => keks(2),
        },
        { group: g?.group as string, keyring: "app" },
        {
          wrappedDek: g?.wrappedDek as string,
          kek: { kind: "env", version: 2 },
        },
      );
      expect(dek).toHaveLength(32);
    }
  });

  test("rotation lists groups whose version is missing", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    // 60 groups under version 1, which goes away; 5 under version 2.
    await seed(t, 60, 1, "lost");
    await seed(t, 5, 2, "kept");
    vi.stubEnv("SECRETS_KEKS", keks(2, 3));
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    await runJobs(t);
    const job = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(job?.finished).toBe(true);
    expect(job?.error).toBeUndefined();
    expect(job?.done).toBe(5);
    // Listed, never skipped silently: the first 50, and all counted.
    expect(job?.unavailableCount).toBe(60);
    expect(job?.unavailable).toHaveLength(MAX_UNAVAILABLE_LISTED);
    for (const u of job?.unavailable ?? []) {
      expect(u.group).toMatch(/^lost-/);
      expect(u.reason).toContain("key_unavailable");
      expect(u.reason).toContain("version 1");
    }
    const { groups } = await tables(t);
    expect(
      groups.filter((g) => g.group.startsWith("lost")).map((g) => g.kek),
    ).toEqual(Array(60).fill({ kind: "env", version: 1 }));
    expect(
      groups.filter((g) => g.group.startsWith("kept")).map((g) => g.kek),
    ).toEqual(Array(5).fill({ kind: "env", version: 3 }));
  });

  test("kms rotation uses ReEncrypt to the new keyId", async () => {
    const { t, fake, component, secrets, inAction, inMutation } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v1",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        group: "shared",
        name: "a",
        value: "v2",
        keyring: "vault",
      });
    });
    const next = client(component, NEXT_ARN);
    fake.calls.length = 0;
    script.calls = [];
    await inMutation((ctx) => next.rotateKek(ctx, { keyring: "vault" }));
    await runJobs(t);
    // One ReEncrypt a group, to the new key: the DEK never left KMS.
    expect(ops(fake)).toEqual([
      ["ReEncrypt", NEXT_ARN],
      ["ReEncrypt", NEXT_ARN],
    ]);
    expect(script.calls.map((c) => [c.purpose, c.keyArn])).toEqual([
      ["rewrap", NEXT_ARN],
      ["rewrap", NEXT_ARN],
    ]);
    const { groups } = await tables(t);
    expect(groups.map((g) => g.kek.keyArn)).toEqual([NEXT_ARN, NEXT_ARN]);
    // Read by the new stored ARN; the old key can go.
    fake.disableKey(ARN);
    fake.calls.length = 0;
    expect(
      await inAction(async (ctx) => [
        await next.getOrThrow(ctx, { ...ref, name: "a" }),
        await next.getOrThrow(ctx, { group: "shared", name: "a" }),
      ]),
    ).toEqual(["v1", "v2"]);
    expect(ops(fake)).toEqual([
      ["Decrypt", NEXT_ARN],
      ["Decrypt", NEXT_ARN],
    ]);
    // A second rotation finds every group on target: no KMS call.
    fake.calls.length = 0;
    await inMutation((ctx) => next.rotateKek(ctx, { keyring: "vault" }));
    await runJobs(t);
    expect(fake.calls).toEqual([]);
  });

  test("cross-region rotation uses decrypt and encrypt", async () => {
    const { t, fake, component, secrets, inAction, inMutation } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v1", keyring: "vault" }),
    );
    const released = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    const west = client(component, WEST_ARN);
    fake.calls.length = 0;
    script.calls = [];
    await inMutation((ctx) => west.rotateKek(ctx, { keyring: "vault" }));
    await runJobs(t);
    expect(ops(fake)).toEqual([
      ["Decrypt", ARN],
      ["Encrypt", WEST_ARN],
    ]);
    // Each call with its own credentials: unwrap about the source key,
    // wrap about the target.
    expect(script.calls.map((c) => [c.purpose, c.keyArn])).toEqual([
      ["rewrap", WEST_ARN],
      ["unwrap", ARN],
      ["wrap", WEST_ARN],
    ]);
    expect((await groupOf(t, ref.tenant, ref.group))?.kek.keyArn).toBe(
      WEST_ARN,
    );
    // The same DEK: the released key opens, and the value reads.
    const read = await inAction(async (ctx) => ({
      value: await west.getOrThrow(ctx, { ...ref, name: "a" }),
      sealed: await west.sealed(ctx, ref),
    }));
    expect(read.value).toBe("v1");
    if (read.sealed === null) throw new Error("sealed");
    expect(await openSealed(released, read.sealed)).toEqual({ a: "v1" });
  });

  test("rotateKek keeps per-tenant keys", async () => {
    const { t, fake, component, secrets, inAction, inMutation } = setup();
    script.respond = (call) => ({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
      ...(call.tenant === "t1" ? { keyArn: TENANT_ARN } : {}),
    });
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "own",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        tenant: "t2",
        group: ref.group,
        name: "a",
        value: "shared",
        keyring: "vault",
      });
    });
    expect((await groupOf(t, "t1", ref.group))?.kek.keyArn).toBe(TENANT_ARN);
    const next = client(component, NEXT_ARN);
    fake.calls.length = 0;
    const { jobId } = await inMutation((ctx) =>
      next.rotateKek(ctx, { keyring: "vault" }),
    );
    await runJobs(t);
    // t1 stays on its own key (no KMS call); t2 moves to the new keyId.
    expect(ops(fake)).toEqual([["ReEncrypt", NEXT_ARN]]);
    expect((await groupOf(t, "t1", ref.group))?.kek.keyArn).toBe(TENANT_ARN);
    expect((await groupOf(t, "t2", ref.group))?.kek.keyArn).toBe(NEXT_ARN);
    expect(await inAction((ctx) => next.job(ctx, { jobId }))).toMatchObject({
      done: 2,
      unavailableCount: 0,
      finished: true,
    });
    expect(
      await inAction(async (ctx) => [
        await next.getOrThrow(ctx, { ...ref, name: "a" }),
        await next.getOrThrow(ctx, {
          tenant: "t2",
          group: ref.group,
          name: "a",
        }),
      ]),
    ).toEqual(["own", "shared"]);
  });

  test("a failed page can be resumed", async () => {
    const { t, fake, component, secrets, inAction, inMutation, inQuery } =
      setup();
    await inAction(async (ctx) => {
      for (const g of ["g1", "g2", "g3"]) {
        await secrets.put(ctx, {
          group: g,
          name: "a",
          value: g,
          keyring: "vault",
        });
      }
    });
    // KMS answers ReEncrypt with an internal error while `down`.
    let down = true;
    registerProvider(
      "aws-kms",
      createKmsProvider({
        random: () => 0,
        fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
          const req = new Request(input, init);
          if (
            down &&
            req.headers.get("x-amz-target") === "TrentService.ReEncrypt"
          ) {
            return new Response(
              JSON.stringify({ __type: "KMSInternalException", message: "" }),
              { status: 500 },
            );
          }
          return fake.fetch(req);
        }) as typeof fetch,
      }),
    );
    const next = client(component, NEXT_ARN);
    const first = await inMutation((ctx) =>
      next.rotateKek(ctx, { keyring: "vault" }),
    );
    await runJobs(t);
    const failed = await inQuery((ctx) => next.job(ctx, first));
    expect(failed?.finished).toBe(false);
    expect(failed?.error).toContain("kms_unavailable");
    expect(failed?.done).toBe(0);
    // A transient failure fails the page, not the groups.
    expect(failed?.unavailableCount).toBe(0);
    // The job's error names no credential.
    const rows = JSON.stringify(await tables(t));
    for (const secret of [TEST_SECRET, TEST_KEY_ID]) {
      expect(rows).not.toContain(secret);
    }
    expect((await tables(t)).groups.map((g) => g.kek.keyArn)).toEqual([
      ARN,
      ARN,
      ARN,
    ]);

    down = false;
    const resumed = await inMutation((ctx) =>
      next.rotateKek(ctx, { keyring: "vault" }),
    );
    expect(resumed.jobId).toBe(first.jobId);
    expect((await inQuery((ctx) => next.job(ctx, first)))?.error).toBe(
      undefined,
    );
    await runJobs(t);
    expect(await inQuery((ctx) => next.job(ctx, first))).toMatchObject({
      done: 3,
      finished: true,
      unavailableCount: 0,
    });
    const { groups, jobs } = await tables(t);
    expect(groups.map((g) => g.kek.keyArn)).toEqual([
      NEXT_ARN,
      NEXT_ARN,
      NEXT_ARN,
    ]);
    expect(jobs).toHaveLength(1);
  });

  test("a second rotateKek resumes the unfinished job", async () => {
    const { t, secrets, inMutation } = setup();
    await seed(t, 3, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    const first = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    const second = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    expect(second.jobId).toBe(first.jobId);
    await runJobs(t);
    const { groups, events, jobs } = await tables(t);
    expect(jobs).toHaveLength(1);
    expect(jobs[0]).toMatchObject({ done: 3, finished: true });
    // Each group re-wrapped once.
    expect(events.filter((e) => e.kind === "kek_rotated")).toHaveLength(3);
    expect(groups.every((g) => g.kek.version === 2)).toBe(true);
    // A finished job isn't resumed: the next call starts another.
    const third = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    expect(third.jobId).not.toBe(first.jobId);
    await runJobs(t);
    expect((await tables(t)).jobs).toHaveLength(2);
    // An undeclared keyring is refused.
    const undeclared = await inMutation((ctx) =>
      outcome(secrets.rotateKek(ctx, { keyring: "nope" })),
    );
    expect(undeclared.code).toBe("invalid_argument");
  });

  test("job reports progress and finished", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    await seed(t, 150, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    const started = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(started).toEqual({
      id: jobId,
      kind: "rotateKek",
      keyring: "app",
      done: 0,
      unavailable: [],
      unavailableCount: 0,
      finished: false,
      startedAt: expect.any(Number),
    });
    // One page.
    vi.advanceTimersToNextTimer();
    await t.finishInProgressScheduledFunctions();
    expect(await inQuery((ctx) => secrets.job(ctx, { jobId }))).toMatchObject({
      done: 100,
      finished: false,
    });
    await runJobs(t);
    const finished = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(finished).toMatchObject({ done: 150, finished: true });
    expect(finished?.finishedAt).toBeGreaterThanOrEqual(
      finished?.startedAt ?? Number.POSITIVE_INFINITY,
    );
    // Each page was scheduled with the job id only: no config, no key.
    const scheduled = await inComponent(t, async (ctx) => {
      const system = ctx.db.system as unknown as {
        query: (table: string) => {
          collect: () => Promise<{ name: string; args: unknown[] }[]>;
        };
      };
      return await system.query("_scheduled_functions").collect();
    });
    expect(scheduled.map((s) => [s.name, s.args])).toEqual(
      Array(2).fill(["rotation:page", [{ jobId, run: 0 }]]),
    );
    // No such job: null, for garbage and for another table's id.
    const groupId = (await tables(t)).groups[0]?._id as string;
    expect(
      await inQuery(async (ctx) => [
        await secrets.job(ctx, { jobId: "nope" }),
        await secrets.job(ctx, { jobId: groupId }),
      ]),
    ).toEqual([null, null]);
  });
});

describe("KEK rotation jobs under races", () => {
  test("a page under a superseded config stops", async () => {
    const { t, fake, component, secrets, inAction, inMutation, inQuery } =
      setup();
    await inAction(async (ctx) => {
      for (const g of ["g1", "g2", "g3"]) {
        await secrets.put(ctx, {
          group: g,
          name: "a",
          value: g,
          keyring: "vault",
        });
      }
    });
    const a = client(component, NEXT_ARN);
    const b = client(component, TENANT_ARN);
    // The first page (config a) stops at its first re-wrap until the job has
    // been resumed under config b.
    let reached = () => {};
    const started = new Promise<void>((r) => {
      reached = r;
    });
    let open = () => {};
    const gate = new Promise<void>((r) => {
      open = r;
    });
    const real = fakeKmsProvider(fake, { random: () => 0 });
    let first = true;
    registerProvider("aws-kms", {
      ...real,
      async rekey(pc, binding, w) {
        if (first) {
          first = false;
          reached();
          await gate;
        }
        return await real.rekey(pc, binding, w);
      },
    });
    const { jobId } = await inMutation((ctx) =>
      a.rotateKek(ctx, { keyring: "vault" }),
    );
    const run = runJobs(t);
    await started;
    const resumed = await inMutation((ctx) =>
      b.rotateKek(ctx, { keyring: "vault" }),
    );
    expect(resumed.jobId).toBe(jobId);
    open();
    await run;
    // Every group on config b's key: the stale page wrote nothing.
    const { groups, events, jobs } = await tables(t);
    expect(groups.map((g) => g.kek.keyArn)).toEqual([
      TENANT_ARN,
      TENANT_ARN,
      TENANT_ARN,
    ]);
    expect(events.filter((e) => e.kind === "kek_rotated")).toHaveLength(3);
    expect(jobs).toHaveLength(1);
    expect(await inQuery((ctx) => b.job(ctx, { jobId }))).toMatchObject({
      done: 3,
      unavailable: [],
      unavailableCount: 0,
      finished: true,
    });
    expect(
      (await inQuery((ctx) => b.job(ctx, { jobId })))?.error,
    ).toBeUndefined();
    expect(
      await inAction(async (ctx) => [
        await b.getOrThrow(ctx, { group: "g1", name: "a" }),
        await b.getOrThrow(ctx, { group: "g3", name: "a" }),
      ]),
    ).toEqual(["g1", "g3"]);
  });

  test("a page clears a stale error", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    await seed(t, 3, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    // An error a duplicate page left behind.
    await inComponent(t, async (ctx) => {
      const db = ctx.db as unknown as {
        patch: (id: string, v: Record<string, unknown>) => Promise<void>;
      };
      await db.patch(jobId, { error: "kms_unavailable: stale" });
    });
    await runJobs(t);
    const job = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(job).toMatchObject({ done: 3, finished: true });
    expect(job?.error).toBeUndefined();
  });

  test("an unexpected page error names the group", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    await seed(t, 3, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    registerProvider("env", {
      ...envProvider,
      async rekey(pc, b, w) {
        if (b.group === "g-0001") throw new TypeError(`boom ${TEST_SECRET}`);
        return await envProvider.rekey(pc, b, w);
      },
    });
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    await runJobs(t);
    const job = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(job?.finished).toBe(false);
    expect(job?.error).toContain("unexpected error");
    expect(job?.error).toContain('group "g-0001"');
    expect(job?.error).not.toContain("boom");
    expect(job?.error).not.toContain(TEST_SECRET);
  });

  test("a resumed job starts over, skipping groups already on target", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    // One group the job can't reach (version 3 isn't in SECRETS_KEKS), on
    // the first page, then 150 it can.
    await seed(t, 1, 3, "a");
    await seed(t, 150, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    let down = true;
    registerProvider("env", {
      ...envProvider,
      async rekey(pc, b, w) {
        if (down && b.group >= "g-0120") {
          throw new SecretsError("kms_unavailable", "down for the test", {
            keyring: b.keyring,
            group: b.group,
          });
        }
        return await envProvider.rekey(pc, b, w);
      },
    });
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    await runJobs(t);
    const failed = await inQuery((ctx) => secrets.job(ctx, { jobId }));
    expect(failed).toMatchObject({
      done: 99,
      finished: false,
      unavailableCount: 1,
    });
    expect(failed?.error).toContain("kms_unavailable");
    down = false;
    await inMutation((ctx) => secrets.rotateKek(ctx, { keyring: "app" }));
    // The resume counts afresh, from the first page.
    expect(await inQuery((ctx) => secrets.job(ctx, { jobId }))).toMatchObject({
      done: 0,
      unavailable: [],
      unavailableCount: 0,
      finished: false,
    });
    await runJobs(t);
    // The unreachable group is listed once, by the pass that finished.
    expect(await inQuery((ctx) => secrets.job(ctx, { jobId }))).toMatchObject({
      done: 150,
      finished: true,
      unavailable: [{ group: "a-0000", reason: expect.any(String) }],
      unavailableCount: 1,
    });
    const { groups, events } = await tables(t);
    expect(groups.filter((g) => g.kek.version === 2)).toHaveLength(150);
    // Page 1's groups, and page 2's first 20 (written before it failed),
    // were skipped on the resume, not re-wrapped again.
    expect(events.filter((e) => e.kind === "kek_rotated")).toHaveLength(150);
  });

  test("a job resumed with a new target moves every group to it", async () => {
    const { t, secrets, inMutation, inQuery } = setup();
    await seed(t, 150, 1);
    vi.stubEnv("SECRETS_KEKS", keks(1, 2));
    let down = true;
    registerProvider("env", {
      ...envProvider,
      async rekey(pc, b, w) {
        if (down && b.group >= "g-0120") {
          throw new SecretsError("kms_unavailable", "down for the test", {
            keyring: b.keyring,
            group: b.group,
          });
        }
        return await envProvider.rekey(pc, b, w);
      },
    });
    const { jobId } = await inMutation((ctx) =>
      secrets.rotateKek(ctx, { keyring: "app" }),
    );
    await runJobs(t);
    // The first page went to version 2; then version 3 is added, and the
    // job resumed: its target is now version 3.
    down = false;
    vi.stubEnv("SECRETS_KEKS", keks(1, 2, 3));
    await inMutation((ctx) => secrets.rotateKek(ctx, { keyring: "app" }));
    await runJobs(t);
    expect(await inQuery((ctx) => secrets.job(ctx, { jobId }))).toMatchObject({
      done: 150,
      finished: true,
      unavailableCount: 0,
    });
    const { groups } = await tables(t);
    expect(groups.filter((g) => g.kek.version === 3)).toHaveLength(150);
  });

  test("a resume stops a page still running, under the same config", async () => {
    const { t, fake, component, secrets, inAction, inMutation, inQuery } =
      setup();
    await inAction(async (ctx) => {
      for (const g of ["g1", "g2", "g3"]) {
        await secrets.put(ctx, {
          group: g,
          name: "a",
          value: g,
          keyring: "vault",
        });
      }
    });
    const next = client(component, NEXT_ARN);
    // The first page stops at its first re-wrap until the job has been
    // resumed, under the same config.
    let reached = () => {};
    const started = new Promise<void>((r) => {
      reached = r;
    });
    let open = () => {};
    const gate = new Promise<void>((r) => {
      open = r;
    });
    const real = fakeKmsProvider(fake, { random: () => 0 });
    let first = true;
    registerProvider("aws-kms", {
      ...real,
      async rekey(pc, binding, w) {
        if (first) {
          first = false;
          reached();
          await gate;
        }
        return await real.rekey(pc, binding, w);
      },
    });
    const { jobId } = await inMutation((ctx) =>
      next.rotateKek(ctx, { keyring: "vault" }),
    );
    fake.calls.length = 0;
    const run = runJobs(t);
    await started;
    const resumed = await inMutation((ctx) =>
      next.rotateKek(ctx, { keyring: "vault" }),
    );
    expect(resumed.jobId).toBe(jobId);
    open();
    await run;
    // The stopped page made one KMS call (its first group's, not written);
    // the resumed pass one a group.
    expect(ops(fake).filter(([op]) => op === "ReEncrypt")).toHaveLength(4);
    const { groups, events } = await tables(t);
    expect(groups.map((g) => g.kek.keyArn)).toEqual([
      NEXT_ARN,
      NEXT_ARN,
      NEXT_ARN,
    ]);
    expect(events.filter((e) => e.kind === "kek_rotated")).toHaveLength(3);
    expect(await inQuery((ctx) => next.job(ctx, { jobId }))).toMatchObject({
      done: 3,
      unavailableCount: 0,
      finished: true,
    });
  });

  test("advance and fail keep to the page's run, cursor and config", async () => {
    const t = convexTest(schema, componentModules);
    // A job from before `run` was kept: run 0.
    const jobId = await t.run((ctx) =>
      ctx.db.insert("jobs", {
        kind: "rotateKek",
        keyring: "app",
        configHash: "h1",
        done: 0,
        unavailable: [],
        unavailableCount: 0,
        finished: false,
        startedAt: 0,
      }),
    );
    const advance = (from: string | null, hash = "h1", run = 0) =>
      t.mutation(internal.rotation.advance, {
        jobId,
        run,
        hash,
        from,
        cursor: "c1",
        isDone: false,
        done: 5,
        failed: [{ group: "x", reason: "key_unavailable: gone" }],
      });
    // A page of another run: nothing counted.
    expect(await advance(null, "h1", 1)).toBe(false);
    expect(await advance(null)).toBe(true);
    // A second page from the same cursor lost the race: nothing counted.
    expect(await advance(null)).toBe(false);
    // A page under a superseded config: nothing counted.
    expect(await advance("c1", "h0")).toBe(false);
    const job = () => t.run((ctx) => ctx.db.get(jobId));
    expect(await job()).toMatchObject({
      cursor: "c1",
      done: 5,
      unavailableCount: 1,
    });
    const fail = (a: { from?: string | null; hash?: string; run?: number }) =>
      t.mutation(internal.rotation.fail, {
        jobId,
        run: 0,
        ...a,
        error: "boom",
      });
    // A stale page's failure is ignored: another cursor, another config,
    // another run (also before the page read the job).
    await fail({ from: null, hash: "h1" });
    await fail({ from: "c1", hash: "h0" });
    await fail({ from: "c1", hash: "h1", run: 1 });
    await fail({ run: 1 });
    expect((await job())?.error).toBeUndefined();
    await fail({ from: "c1", hash: "h1" });
    expect((await job())?.error).toBe("boom");
  });
});

describe("DEK rotation", () => {
  test("a failed rotateGroup zeroes no key still in use", async () => {
    const { t, secrets, inAction } = setup();
    await inAction(async (ctx) => {
      for (const name of ["a", "b", "c", "d"]) {
        await secrets.put(ctx, {
          ...ref,
          name,
          value: `v-${name}`,
          keyring: "app",
        });
      }
    });
    // The first secret no longer opens.
    await inComponent(t, async (ctx) => {
      const db = ctx.db as unknown as {
        query: (table: string) => {
          collect: () => Promise<{ _id: string; name: string }[]>;
        };
        patch: (id: string, v: Record<string, unknown>) => Promise<void>;
      };
      const a = (await db.query("secrets").collect()).find(
        (r) => r.name === "a",
      );
      await db.patch(a?._id as string, { ciphertext: "v1.AAAA.AAAA" });
    });
    // Every key WebCrypto imports, as the bytes it was handed.
    const subtle = globalThis.crypto.subtle;
    const imported: Uint8Array[] = [];
    const importKey = subtle.importKey.bind(subtle);
    vi.spyOn(subtle, "importKey").mockImplementation(((
      format: "raw",
      keyData: BufferSource,
      ...rest: [AlgorithmIdentifier, boolean, KeyUsage[]]
    ) => {
      imported.push(
        new Uint8Array(
          ArrayBuffer.isView(keyData)
            ? keyData.buffer.slice(
                keyData.byteOffset,
                keyData.byteOffset + keyData.byteLength,
              )
            : keyData,
        ),
      );
      return importKey(format, keyData, ...rest);
    }) as typeof subtle.importKey);
    try {
      const failed = await inAction((ctx) =>
        outcome(secrets.rotateGroup(ctx, ref)),
      );
      expect(failed.code).toBe("integrity");
      // Let any sibling seal still running finish.
      vi.useRealTimers();
      await new Promise((r) => setTimeout(r, 50));
      expect(imported.length).toBeGreaterThan(0);
      expect(imported.filter((k) => k.every((b) => b === 0))).toEqual([]);
    } finally {
      vi.restoreAllMocks();
    }
  });

  test("dek rotation changes dekVersion and old released key fails", async () => {
    const { t, secrets, inAction, inQuery } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "app",
      });
      await secrets.put(ctx, { ...ref, name: "b", value: "v-b" });
    });
    const old = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    const before = await tables(t);
    expect(await inAction((ctx) => secrets.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
    const after = await tables(t);
    // Every ciphertext replaced, the values the same.
    for (const s of after.secrets) {
      expect(before.secrets.map((x) => x.ciphertext)).not.toContain(
        s.ciphertext,
      );
    }
    expect(
      await inQuery(async (ctx) => [
        await secrets.getOrThrow(ctx, { ...ref, name: "a" }),
        await secrets.getOrThrow(ctx, { ...ref, name: "b" }),
      ]),
    ).toEqual(["v-a", "v-b"]);
    const sealed = await inQuery((ctx) => secrets.sealed(ctx, ref));
    if (sealed === null) throw new Error("sealed");
    expect(sealed.dekVersion).toBe(2);
    // The old key no longer opens: refused by version, and by the key itself.
    const refused = async (k: typeof old) =>
      await openSealed(k, sealed).then(
        () => "ok",
        (e: SecretsError) => e.code,
      );
    expect(await refused(old)).toBe("integrity");
    expect(await refused({ ...old, dekVersion: 2 })).toBe("integrity");
    const fresh = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    expect(fresh.dekVersion).toBe(2);
    expect(fromBase64(fresh.dek)).not.toEqual(fromBase64(old.dek));
    expect(await openSealed(fresh, sealed)).toEqual({ a: "v-a", b: "v-b" });
    expect(after.events.filter((e) => e.kind === "dek_rotated")).toEqual([
      expect.objectContaining({ ...ref, keyring: "app" }),
    ]);
    // A missing group is not_found.
    expect(
      (
        await inAction((ctx) =>
          outcome(secrets.rotateGroup(ctx, { group: "x" })),
        )
      ).code,
    ).toBe("not_found");
  });

  test("kms dek rotation makes the new dek under the keyring's key", async () => {
    const { t, fake, component, secrets, inAction } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      });
      await secrets.put(ctx, { ...ref, name: "b", value: "v-b" });
    });
    const old = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    // The keyring now declares another key: the new DEK is made under it.
    const next = client(component, NEXT_ARN);
    fake.calls.length = 0;
    expect(await inAction((ctx) => next.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
    // The old DEK by Decrypt pinned to its stored key, the new one by
    // GenerateDataKey under the declared key.
    expect(ops(fake)).toEqual([
      ["Decrypt", ARN],
      ["GenerateDataKey", NEXT_ARN],
    ]);
    const group = await groupOf(t, ref.tenant, ref.group);
    expect(group?.kek).toEqual({ kind: "aws-kms", keyArn: NEXT_ARN });
    expect(group?.dekVersion).toBe(2);
    // The values read under the new key alone.
    fake.disableKey(ARN);
    const read = await inAction(async (ctx) => ({
      values: [
        await next.getOrThrow(ctx, { ...ref, name: "a" }),
        await next.getOrThrow(ctx, { ...ref, name: "b" }),
      ],
      sealed: await next.sealed(ctx, ref),
    }));
    expect(read.values).toEqual(["v-a", "v-b"]);
    if (read.sealed === null) throw new Error("sealed");
    expect(read.sealed.dekVersion).toBe(2);
    // The old released key no longer opens.
    expect(
      await openSealed(old, read.sealed).then(
        () => "ok",
        (e: SecretsError) => e.code,
      ),
    ).toBe("integrity");
    expect(
      (await tables(t)).events.filter((e) => e.kind === "dek_rotated"),
    ).toEqual([expect.objectContaining({ ...ref, keyring: "vault" })]);
  });

  test("put during rotateGroup is never lost", async () => {
    // The component on its own, so a provider hook can call its put
    // mutation while the rotation's action is between its read and swap.
    const t = convexTest(schema, componentModules);
    const { config, hash } = await buildConfig({
      keyrings: { app: { kek: "env" } },
    });
    const put = (name: string, value: string) =>
      t.mutation(api.secrets.putMutation, { ...ref, name, value });
    const rotate = () =>
      t.action(api.rotation.rotateGroup, { config, hash, ...ref });
    const read = (name: string) => t.query(api.secrets.get, { ...ref, name });
    await t.action(api.secrets.putAction, {
      config,
      hash,
      ...ref,
      name: "a",
      value: "v-a",
      keyring: "app",
    });
    // A put lands between the rotation's read and its swap: the first new
    // DEK is made after the read.
    let generated = 0;
    registerProvider("env", {
      ...envProvider,
      async generate(pc, b) {
        generated++;
        if (generated === 1) await put("b", "during");
        return await envProvider.generate(pc, b);
      },
    });
    expect(await rotate()).toEqual({ dekVersion: 2 });
    // The swap saw the group changed, and the rotation read it again.
    expect(generated).toBe(2);
    expect(await read("a")).toMatchObject({ ok: true, value: "v-a" });
    expect(await read("b")).toMatchObject({ ok: true, value: "during" });
    const group = await t.run((ctx) => ctx.db.query("groups").first());
    expect(group?.dekVersion).toBe(2);
    expect(group?.secretCount).toBe(2);

    // A group that changes on every attempt: refused after 3.
    generated = 0;
    registerProvider("env", {
      ...envProvider,
      async generate(pc, b) {
        generated++;
        await put("c", `n-${generated}`);
        return await envProvider.generate(pc, b);
      },
    });
    const busy = fromConvexError(
      await rotate().then(
        () => null,
        (e: unknown) => e,
      ),
    );
    if (!(busy instanceof SecretsError)) throw busy;
    expect(busy.code).toBe("invalid_argument");
    expect(busy.message).toContain("group changed during rotation");
    expect(generated).toBe(3);
    // Nothing swapped; every put kept, readable under the DEK it was sealed with.
    expect(
      (await t.run((ctx) => ctx.db.query("groups").first()))?.dekVersion,
    ).toBe(2);
    expect(await read("c")).toMatchObject({ ok: true, value: "n-3" });
  });

  test("an action put of an existing name during rotateGroup is never lost", async () => {
    const t = convexTest(schema, componentModules);
    const { config, hash } = await buildConfig({
      keyrings: { app: { kek: "env" } },
    });
    const putAction = (value: string) =>
      t.action(api.secrets.putAction, {
        config,
        hash,
        ...ref,
        name: "a",
        value,
        keyring: "app",
      });
    await putAction("v-1");
    // The put replaces `a` between the rotation's read and its swap.
    let generated = 0;
    registerProvider("env", {
      ...envProvider,
      async generate(pc, b) {
        generated++;
        if (generated === 1) await putAction("v-2");
        return await envProvider.generate(pc, b);
      },
    });
    expect(
      await t.action(api.rotation.rotateGroup, { config, hash, ...ref }),
    ).toEqual({ dekVersion: 2 });
    // The swap saw the put's revision, and the rotation read the group again.
    expect(generated).toBe(2);
    expect(await t.query(api.secrets.get, { ...ref, name: "a" })).toMatchObject(
      { ok: true, value: "v-2" },
    );
  });

  test("rotateGroup is refused by a KEK rotation run during it", async () => {
    // The component on its own, so a provider hook can run a whole KEK
    // rotation while the DEK rotation is between its generate and swap.
    const t = convexTest(schema, componentModules);
    const { config, hash } = await buildConfig({
      keyrings: { app: { kek: "env" } },
    });
    const read = (name: string) => t.query(api.secrets.get, { ...ref, name });
    await t.action(api.secrets.putAction, {
      config,
      hash,
      ...ref,
      name: "a",
      value: "v-a",
      keyring: "app",
    });
    // The first new DEK is made under version 1; then version 2 is added
    // and the KEK rotation runs to the end, moving the group to version 2.
    // A running action may go on reading the old `SECRETS_KEKS`, so the
    // rotation can't count on making its DEK again under version 2.
    let generated = 0;
    let jobId: string | undefined;
    registerProvider("env", {
      ...envProvider,
      async generate(pc, b) {
        generated++;
        const made = await envProvider.generate(pc, b);
        if (generated === 1) {
          // In the millisecond the call began: a job starting then still
          // counts as during the call.
          vi.setSystemTime(began);
          vi.stubEnv("SECRETS_KEKS", keks(1, 2));
          ({ jobId } = await t.mutation(api.rotation.rotateKek, {
            config,
            hash,
            keyring: "app",
          }));
          await runJobs(t);
        }
        return made;
      },
    });
    vi.setSystemTime(Date.now() + 60_000);
    const began = Date.now();
    const refused = fromConvexError(
      await t.action(api.rotation.rotateGroup, { config, hash, ...ref }).then(
        () => null,
        (e: unknown) => e,
      ),
    );
    if (!(refused instanceof SecretsError)) throw refused;
    expect(refused.code).toBe("invalid_argument");
    expect(refused.message).toContain(
      'the key of keyring "app" was rotated during this call',
    );
    expect(refused.keyring).toBe("app");
    if (jobId === undefined) throw new Error("no job");
    expect(await t.query(api.rotation.job, { jobId })).toMatchObject({
      done: 1,
      unavailableCount: 0,
      finished: true,
    });
    // Refused at once, not made again: the group is where the job put it.
    expect(generated).toBe(1);
    const group = await t.run((ctx) => ctx.db.query("groups").first());
    expect(group?.kek).toEqual({ kind: "env", version: 2 });
    expect(group?.dekVersion).toBe(1);
    expect(await read("a")).toMatchObject({ ok: true, value: "v-a" });
    // Called again (later than the job), it rotates under version 2.
    vi.setSystemTime(Date.now() + 60_000);
    expect(
      await t.action(api.rotation.rotateGroup, { config, hash, ...ref }),
    ).toEqual({ dekVersion: 2 });
    expect((await t.run((ctx) => ctx.db.query("groups").first()))?.kek).toEqual(
      { kind: "env", version: 2 },
    );
    // Version 1 can go: nothing is left under it.
    vi.stubEnv("SECRETS_KEKS", keks(2));
    expect(await read("a")).toMatchObject({ ok: true, value: "v-a" });
  });
});

describe("action puts under races", () => {
  /**
   * The component on its own, with env keyrings `app` and `spare` and group
   * `ref` holding `a` under `app`. A hook on the env provider's unwrap runs
   * `race` (on the next `times` unwraps, not nested) after a DEK is
   * unwrapped, so between a put's read of the group and its write.
   */
  async function racing() {
    vi.stubEnv("SECRETS_KEKS", `${keks(1)},spare:1:${toBase64(KEKS.v2)}`);
    const t = convexTest(schema, componentModules);
    const { config, hash } = await buildConfig({
      keyrings: { app: { kek: "env" }, spare: { kek: "env" } },
    });
    const putAction = (name: string, value: string, keyring?: string) =>
      t.action(api.secrets.putAction, {
        config,
        hash,
        ...ref,
        name,
        value,
        ...(keyring === undefined ? {} : { keyring }),
      });
    await putAction("a", "v-a", "app");
    const hook = {
      unwraps: 0,
      times: 0,
      race: async () => {},
    };
    let busy = false;
    registerProvider("env", {
      ...envProvider,
      async unwrap(pc, b, wrapped) {
        hook.unwraps++;
        const dek = await envProvider.unwrap(pc, b, wrapped);
        if (!busy && hook.times > 0) {
          hook.times--;
          busy = true;
          try {
            await hook.race();
          } finally {
            busy = false;
          }
        }
        return dek;
      },
    });
    /** Runs `race` during the next `times` unwraps; the unwrap count from 0. */
    const arm = (race: () => Promise<unknown>, times = 1) => {
      hook.unwraps = 0;
      hook.times = times;
      hook.race = async () => {
        await race();
      };
    };
    const read = (name: string) => t.query(api.secrets.get, { ...ref, name });
    const group = () => t.run((ctx) => ctx.db.query("groups").first());
    return { t, config, hash, putAction, arm, hook, read, group };
  }

  test("a put racing puts and deletes of other secrets writes at once", async () => {
    const { t, putAction, arm, hook, read, group } = await racing();
    const before = await group();
    arm(() => putAction("b", "v-b"));
    await putAction("c", "v-c");
    // One unwrap for the put, one for the racing put: no retry.
    expect(hook.unwraps).toBe(2);
    arm(() => t.mutation(api.secrets.delete, { ...ref, name: "a" }));
    await putAction("c", "v-c2");
    expect(hook.unwraps).toBe(1);
    expect(await read("a")).toMatchObject({ ok: false });
    expect(await read("b")).toMatchObject({ ok: true, value: "v-b" });
    expect(await read("c")).toMatchObject({ ok: true, value: "v-c2" });
    // Every put and delete still bumped `revision` and kept `secretCount`.
    const after = await group();
    expect(after?.dekVersion).toBe(before?.dekVersion);
    expect(after?.revision).toBe((before?.revision ?? 0) + 4);
    expect(after?.secretCount).toBe(2);
  });

  test("a put racing a move writes at once and reads after it", async () => {
    const { t, config, hash, putAction, arm, hook, read, group } =
      await racing();
    arm(() =>
      t.action(api.rotation.moveGroup, { config, hash, ...ref, to: "spare" }),
    );
    await putAction("b", "v-b");
    // The put's unwrap and the move's: the put didn't seal again.
    expect(hook.unwraps).toBe(2);
    expect((await group())?.keyring).toBe("spare");
    expect(await read("a")).toMatchObject({ ok: true, value: "v-a" });
    expect(await read("b")).toMatchObject({ ok: true, value: "v-b" });
  });

  test("a put racing rotateGroup seals again under the new DEK", async () => {
    const { config, hash, t, putAction, arm, hook, read, group } =
      await racing();
    const rotate = () =>
      t.action(api.rotation.rotateGroup, { config, hash, ...ref });
    arm(rotate);
    await putAction("b", "v-b");
    // The put's, the rotation's, then the put's again under the new DEK.
    expect(hook.unwraps).toBe(3);
    expect((await group())?.dekVersion).toBe(2);
    expect(await read("a")).toMatchObject({ ok: true, value: "v-a" });
    expect(await read("b")).toMatchObject({ ok: true, value: "v-b" });

    // A DEK rotated during every attempt: refused after 3, nothing written.
    arm(rotate, 3);
    const busy = fromConvexError(
      await putAction("c", "v-c").then(
        () => null,
        (e: unknown) => e,
      ),
    );
    if (!(busy instanceof SecretsError)) throw busy;
    expect(busy.code).toBe("invalid_argument");
    expect(busy.message).toContain("changed during the put 3 times");
    expect((await group())?.dekVersion).toBe(5);
    expect(await read("c")).toMatchObject({ ok: false });
    expect(await read("b")).toMatchObject({ ok: true, value: "v-b" });
  });

  test("a put racing deleteGroup and a re-create lands in the new group under its DEK", async () => {
    const { config, hash, t, putAction, arm, hook, read, group } =
      await racing();
    const old = await group();
    arm(async () => {
      await t.mutation(api.groups.delete, ref);
      await t.action(api.groups.create, {
        config,
        hash,
        ...ref,
        keyring: "app",
      });
    });
    await putAction("b", "v-b", "app");
    // The write refused the deleted row, and the put sealed again under the
    // new group's DEK.
    expect(hook.unwraps).toBe(2);
    const now = await group();
    expect(now?._id).not.toBe(old?._id);
    expect(now?.secretCount).toBe(1);
    const rows = await t.run((ctx) => ctx.db.query("secrets").collect());
    expect(rows.map((r) => [r.name, r.groupId])).toEqual([["b", now?._id]]);
    expect(await read("a")).toMatchObject({ ok: false });
    expect(await read("b")).toMatchObject({ ok: true, value: "v-b" });
  });

  test("new names racing at the cap: the write checks the current count", async () => {
    const { t, putAction, arm, read, group } = await racing();
    for (let i = 1; i < 99; i++) {
      await t.mutation(api.secrets.putMutation, {
        ...ref,
        name: `s${i}`,
        value: "v",
      });
    }
    expect((await group())?.secretCount).toBe(99);
    arm(() => putAction("y", "v-y"));
    const full = fromConvexError(
      await putAction("x", "v-x").then(
        () => null,
        (e: unknown) => e,
      ),
    );
    if (!(full instanceof SecretsError)) throw full;
    expect(full.code).toBe("invalid_argument");
    expect(full.message).toContain("already holds 100 secrets");
    expect((await group())?.secretCount).toBe(100);
    expect(await read("y")).toMatchObject({ ok: true, value: "v-y" });
    expect(await read("x")).toMatchObject({ ok: false });
  });
});

describe("moving a group", () => {
  test("move env to kms keeps values readable", async () => {
    const { t, fake, secrets, inAction, inQuery } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "app",
      });
      await secrets.put(ctx, { ...ref, name: "b", value: "v-b" });
    });
    const released = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    const before = await tables(t);
    fake.calls.length = 0;
    await inAction((ctx) => secrets.moveGroup(ctx, { ...ref, to: "vault" }));
    expect(ops(fake)).toEqual([["Encrypt", ARN]]);
    expect(fake.calls[0]?.context).toEqual({
      "cs:keyring": "vault",
      "cs:group": ref.group,
      "cs:tenant": ref.tenant,
    });
    const after = await tables(t);
    const group = after.groups[0];
    expect(group?.keyring).toBe("vault");
    expect(group?.kek).toEqual({ kind: "aws-kms", keyArn: ARN });
    expect(group?.dekVersion).toBe(1);
    // The values untouched, and readable (now from an action only).
    expect(after.secrets).toEqual(before.secrets);
    expect(
      await inAction(async (ctx) => [
        await secrets.getOrThrow(ctx, { ...ref, name: "a" }),
        await secrets.getOrThrow(ctx, { ...ref, name: "b" }),
      ]),
    ).toEqual(["v-a", "v-b"]);
    expect(
      (await inQuery((ctx) => outcome(secrets.get(ctx, { ...ref, name: "a" }))))
        .code,
    ).toBe("wrong_context");
    // A key released before the move still opens.
    const sealed = await inQuery((ctx) => secrets.sealed(ctx, ref));
    if (sealed === null) throw new Error("sealed");
    expect(await openSealed(released, sealed)).toEqual({ a: "v-a", b: "v-b" });
    expect(after.events.filter((e) => e.kind === "group_moved")).toEqual([
      expect.objectContaining({ ...ref, keyring: "vault" }),
    ]);
    // To the keyring it is under, or one not declared: refused.
    const refused = await inAction(async (ctx) => [
      await outcome(secrets.moveGroup(ctx, { ...ref, to: "vault" })),
      await outcome(secrets.moveGroup(ctx, { ...ref, to: "nope" })),
    ]);
    expect(refused.map((r) => r.code)).toEqual([
      "invalid_argument",
      "invalid_argument",
    ]);
    expect((await tables(t)).groups[0]?.keyring).toBe("vault");
  });

  test("move between two kms keyrings uses each keyring's credentials", async () => {
    const { t, fake, component, inAction } = setup();
    const secrets = client(component, ARN, NEXT_ARN);
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    fake.calls.length = 0;
    script.calls = [];
    await inAction((ctx) => secrets.moveGroup(ctx, { ...ref, to: "jobs" }));
    // Unwrapped with vault's credentials (its query handle), wrapped with
    // jobs' (its action handle) under jobs' key.
    expect(
      script.calls.map((c) => [c.keyring, c.purpose, c.keyArn, c.via]),
    ).toEqual([
      ["vault", "unwrap", ARN, "query"],
      ["jobs", "wrap", NEXT_ARN, "action"],
    ]);
    expect(ops(fake)).toEqual([
      ["Decrypt", ARN],
      ["Encrypt", NEXT_ARN],
    ]);
    expect(fake.calls.map((c) => c.context?.["cs:keyring"])).toEqual([
      "vault",
      "jobs",
    ]);
    const group = await groupOf(t, ref.tenant, ref.group);
    expect(group?.keyring).toBe("jobs");
    expect(group?.kek).toEqual({ kind: "aws-kms", keyArn: NEXT_ARN });
    expect(
      await inAction((ctx) => secrets.getOrThrow(ctx, { ...ref, name: "a" })),
    ).toBe("v-a");
  });
});

describe("a call under a config a KEK rotation replaced", () => {
  /** Moves the clock on, so what follows is later than what came before. */
  const later = () => vi.setSystemTime(Date.now() + 60_000);

  /**
   * A KEK rotation of `keyring` under `opts`, later than anything before,
   * run to the end, from inside a provider call: there a function path
   * names the component's own module, so `rotateKek` is called by `api`.
   * Its config is built now, in an app mutation (handles need one).
   */
  async function kekRotation(
    app: ReturnType<typeof setup>,
    opts: SecretsOptions,
    keyring: string,
  ): Promise<() => Promise<void>> {
    const built = await app.inMutation(() => buildConfig(opts));
    return async () => {
      later();
      await app.t.mutation(api.rotation.rotateKek, {
        ...built,
        keyring,
      });
      await runJobs(app.t);
    };
  }

  /** The same, run now from the test: by the app, through the client. */
  async function kekRotationNow(
    app: ReturnType<typeof setup>,
    opts: SecretsOptions,
    keyring: string,
  ): Promise<void> {
    later();
    const secrets = new Secrets(app.component, opts);
    await app.inMutation((ctx) => secrets.rotateKek(ctx, { keyring }));
    await runJobs(app.t);
  }

  /**
   * The fake KMS provider, with `during` run once inside its first `op`
   * call: between a rotation's or a move's read of the group and its write.
   */
  function hookKms(
    fake: FakeKms,
    op: "generate" | "wrap",
    during: () => Promise<unknown>,
  ): void {
    const base = fakeKmsProvider(fake, { random: () => 0 });
    let armed = true;
    const fire = async () => {
      if (!armed) return;
      armed = false;
      await during();
    };
    registerProvider("aws-kms", {
      ...base,
      async generate(pc, b) {
        const made = await base.generate(pc, b);
        if (op === "generate") await fire();
        return made;
      },
      async wrap(pc, b, dek) {
        const wrapped = await base.wrap(pc, b, dek);
        if (op === "wrap") await fire();
        return wrapped;
      },
    });
  }

  test("rotateGroup refuses to undo a KMS key change made during it", async () => {
    const app = setup();
    const { t, fake, component, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    // While the rotation is between its read and its swap, the keyring's
    // key changes to NEXT_ARN and a KEK rotation moves the group there.
    hookKms(
      fake,
      "generate",
      await kekRotation(app, options(NEXT_ARN), "vault"),
    );
    const refused = await inAction((ctx) =>
      outcome(secrets.rotateGroup(ctx, ref)),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    expect(refused.message).toContain(`group "${ref.group}"`);
    expect(refused.message).toContain('keyring "vault"');
    // The group stays where the KEK rotation put it, with its DEK.
    const group = await groupOf(t, ref.tenant, ref.group);
    expect(group?.kek).toEqual({ kind: "aws-kms", keyArn: NEXT_ARN });
    expect(group?.dekVersion).toBe(1);
    const next = client(component, NEXT_ARN);
    fake.disableKey(ARN);
    expect(
      await inAction((ctx) => next.getOrThrow(ctx, { ...ref, name: "a" })),
    ).toBe("v-a");
    // Called again under the current config, it rotates onto NEXT_ARN.
    later();
    expect(await inAction((ctx) => next.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
  });

  test("moveGroup env to kms refuses a target whose key changed during it", async () => {
    const app = setup();
    const { t, fake, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "app" }),
    );
    const before = await groupOf(t, ref.tenant, ref.group);
    hookKms(fake, "wrap", await kekRotation(app, options(NEXT_ARN), "vault"));
    const refused = await inAction((ctx) =>
      outcome(secrets.moveGroup(ctx, { ...ref, to: "vault" })),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    expect(refused.message).toContain(`group "${ref.group}"`);
    // Nothing moved: the group is still under `app`, as it was.
    expect(await groupOf(t, ref.tenant, ref.group)).toEqual(before);
    expect(
      await inAction((ctx) => secrets.getOrThrow(ctx, { ...ref, name: "a" })),
    ).toBe("v-a");
  });

  test("moveGroup kms to kms refuses a target whose key changed during it", async () => {
    const app = setup();
    const { t, fake, inAction } = app;
    const secrets = client(app.component, ARN, ARN);
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    const before = await groupOf(t, ref.tenant, ref.group);
    hookKms(
      fake,
      "wrap",
      await kekRotation(app, options(ARN, NEXT_ARN), "jobs"),
    );
    const refused = await inAction((ctx) =>
      outcome(secrets.moveGroup(ctx, { ...ref, to: "jobs" })),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "jobs",
    });
    expect(await groupOf(t, ref.tenant, ref.group)).toEqual(before);
    expect(
      await inAction((ctx) => secrets.getOrThrow(ctx, { ...ref, name: "a" })),
    ).toBe("v-a");
  });

  test("a config never recorded, naming a key seen before the job, is stale", async () => {
    const app = setup();
    const { t, component, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    await kekRotationNow(app, options(NEXT_ARN), "vault");
    later();
    // A deploy from before the change, its config differing elsewhere too,
    // so its hash was never recorded: vault still names ARN.
    const stale = new Secrets(component, {
      keyrings: { ...options().keyrings, spare: { kek: "env" } },
    });
    const refused = await inAction((ctx) =>
      outcome(stale.rotateGroup(ctx, ref)),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    expect(refused.message).toContain("with a key a later rotation replaced");
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
  });

  test("a stale call refused during a job is refused again after it", async () => {
    const app = setup();
    const { t, fake, component, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    // A client on ARN whose config was never recorded.
    const stale = client(component, ARN, WEST_ARN);
    hookKms(
      fake,
      "generate",
      await kekRotation(app, options(NEXT_ARN), "vault"),
    );
    const first = await inAction((ctx) => outcome(stale.rotateGroup(ctx, ref)));
    expect(first.message).toContain("was rotated during this call");
    later();
    // Called again unchanged, it is still stale: ARN was seen before the job.
    const again = await inAction((ctx) => outcome(stale.rotateGroup(ctx, ref)));
    expect(again).toMatchObject({ code: "invalid_argument", keyring: "vault" });
    expect(again.message).toContain("with a key a later rotation replaced");
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
  });

  test("a job resumed during the call counts from when it resumed", async () => {
    const app = setup();
    const { t, fake, component, inAction, inMutation } = app;
    const next = client(component, NEXT_ARN);
    // A job under NEXT_ARN starts, and doesn't run yet.
    await inMutation((ctx) => next.rotateKek(ctx, { keyring: "vault" }));
    later();
    // Then a config on ARN, newer than the job's start, makes the group.
    const current = client(component, ARN, WEST_ARN);
    await inAction((ctx) =>
      current.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    // During the rotation the job is resumed under NEXT_ARN and runs.
    hookKms(
      fake,
      "generate",
      await kekRotation(app, options(NEXT_ARN), "vault"),
    );
    const refused = await inAction((ctx) =>
      outcome(current.rotateGroup(ctx, ref)),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    const { groups, jobs } = await tables(t);
    expect(groups.map((g) => g.kek.keyArn)).toEqual([NEXT_ARN]);
    expect(jobs).toEqual([expect.objectContaining({ finished: true })]);
  });

  test("a call under a config newer than the latest job goes ahead", async () => {
    const { t, component, secrets, inAction, inMutation } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        group: "other",
        name: "a",
        value: "v-o",
        keyring: "app",
      });
    });
    // A finished job under ARN; then the keyring's key changes, and no
    // job runs under the new key yet.
    await inMutation((ctx) => secrets.rotateKek(ctx, { keyring: "vault" }));
    await runJobs(t);
    later();
    const next = client(component, NEXT_ARN);
    expect(await inAction((ctx) => next.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
    await inAction((ctx) =>
      next.moveGroup(ctx, { group: "other", to: "vault" }),
    );
    expect((await groupOf(t, undefined, "other"))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
    expect(
      await inAction(async (ctx) => [
        await next.getOrThrow(ctx, { ...ref, name: "a" }),
        await next.getOrThrow(ctx, { group: "other", name: "a" }),
      ]),
    ).toEqual(["v-a", "v-o"]);
  });

  test("a job before the call under a config differing elsewhere doesn't refuse", async () => {
    const app = setup();
    const { t, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    // A job under a newer config: vault's key the same, its credentials
    // handle another, and one more keyring declared.
    const other: SecretsOptions = {
      keyrings: {
        ...options().keyrings,
        vault: kms(ARN, { action: credentialsAction }, true),
        spare: { kek: "env" },
      },
    };
    await kekRotationNow(app, other, "vault");
    later();
    expect(await inAction((ctx) => secrets.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: ARN,
    });
  });

  test("a job started before the call, under its config, doesn't refuse", async () => {
    const app = setup();
    const { t, fake, component, inAction, inMutation } = app;
    await inAction((ctx) =>
      client(component).put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      }),
    );
    later();
    // The key changes to NEXT_ARN and its job starts; its pages run while
    // the rotation, under the same config, is between read and swap.
    const next = client(component, NEXT_ARN);
    await inMutation((ctx) => next.rotateKek(ctx, { keyring: "vault" }));
    later();
    hookKms(fake, "generate", () => runJobs(t));
    fake.calls.length = 0;
    // The swap sees the job's re-wrap, reads the group again and makes the
    // DEK again, under NEXT_ARN.
    expect(await inAction((ctx) => next.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
    expect(ops(fake).filter(([op]) => op === "GenerateDataKey")).toEqual([
      ["GenerateDataKey", NEXT_ARN],
      ["GenerateDataKey", NEXT_ARN],
    ]);
    const { groups, jobs } = await tables(t);
    expect(groups.map((g) => [g.kek.keyArn, g.dekVersion])).toEqual([
      [NEXT_ARN, 2],
    ]);
    expect(jobs).toEqual([expect.objectContaining({ finished: true })]);
  });

  test("a call under a config older than a finished job, naming the old key, is refused", async () => {
    const app = setup();
    const { t, component, secrets, inAction } = app;
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        group: "other",
        name: "a",
        value: "v-o",
        keyring: "app",
      });
    });
    // The key changes to NEXT_ARN and its job runs to the end; then a
    // stale deploy, still on ARN, calls.
    later();
    await kekRotationNow(app, options(NEXT_ARN), "vault");
    later();
    const stale = await inAction(async (ctx) => [
      await outcome(secrets.rotateGroup(ctx, ref)),
      await outcome(secrets.moveGroup(ctx, { group: "other", to: "vault" })),
    ]);
    for (const r of stale) {
      expect(r).toMatchObject({ code: "invalid_argument", keyring: "vault" });
      expect(r.message).toContain("with a key a later rotation replaced");
    }
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
    expect((await groupOf(t, undefined, "other"))?.keyring).toBe("app");
    // Under the current config both go ahead.
    const next = client(component, NEXT_ARN);
    await inAction(async (ctx) => {
      await next.rotateGroup(ctx, ref);
      await next.moveGroup(ctx, { group: "other", to: "vault" });
    });
    expect(
      (await tables(t)).groups.map((g) => [g.group, g.kek.keyArn]),
    ).toEqual([
      [ref.group, NEXT_ARN],
      ["other", NEXT_ARN],
    ]);
  });

  test("rotateKek under a stale config after a finished job is refused", async () => {
    const app = setup();
    const { t, component, secrets, inAction, inMutation } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    await kekRotationNow(app, options(NEXT_ARN), "vault");
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
    later();
    // A stale deploy, still on ARN (seen before the job), calls rotateKek.
    const refused = await inMutation((ctx) =>
      outcome(secrets.rotateKek(ctx, { keyring: "vault" })),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    expect(refused.message).toContain("older than the keyring's last rotation");
    await runJobs(t);
    const { groups, jobs } = await tables(t);
    expect(groups.map((g) => g.kek.keyArn)).toEqual([NEXT_ARN]);
    expect(jobs).toEqual([expect.objectContaining({ finished: true })]);
    // The current config still goes ahead.
    later();
    const next = client(component, NEXT_ARN);
    expect(await inAction((ctx) => next.rotateGroup(ctx, ref))).toEqual({
      dekVersion: 2,
    });
  });

  test("a key a rotation replaced can't be returned to on that keyring", async () => {
    const app = setup();
    const { t, component, secrets, inAction, inMutation } = app;
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        group: "other",
        name: "a",
        value: "v-o",
        keyring: "app",
      });
    });
    // A to B, its job finished; then, much later, the config goes back to A.
    later();
    await kekRotationNow(app, options(NEXT_ARN), "vault");
    for (let i = 0; i < 10; i++) later();
    const back = await inMutation((ctx) =>
      outcome(secrets.rotateKek(ctx, { keyring: "vault" })),
    );
    const calls = await inAction(async (ctx) => [
      await outcome(secrets.rotateGroup(ctx, ref)),
      await outcome(secrets.moveGroup(ctx, { group: "other", to: "vault" })),
      await outcome(
        secrets.createGroup(ctx, { group: "fresh", keyring: "vault" }),
      ),
      await outcome(
        secrets.put(ctx, {
          group: "fresh",
          name: "a",
          value: "v-f",
          keyring: "vault",
        }),
      ),
    ]);
    for (const r of [back, ...calls]) {
      expect(r).toMatchObject({ code: "invalid_argument", keyring: "vault" });
    }
    const { groups, jobs } = await tables(t);
    expect(groups.map((g) => [g.group, g.keyring, g.kek.keyArn])).toEqual([
      [ref.group, "vault", NEXT_ARN],
      ["other", "app", undefined],
    ]);
    expect(jobs).toHaveLength(1);
    // A new key goes ahead: the way to move off B.
    later();
    const newer = client(component, TENANT_ARN);
    await inMutation((ctx) => newer.rotateKek(ctx, { keyring: "vault" }));
    await runJobs(t);
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: TENANT_ARN,
    });
  });

  test("rotateKek under a stale config doesn't take over an open job", async () => {
    const { t, component, secrets, inAction, inMutation } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    const next = client(component, NEXT_ARN);
    const { jobId } = await inMutation((ctx) =>
      next.rotateKek(ctx, { keyring: "vault" }),
    );
    const before = (await tables(t)).jobs;
    later();
    const refused = await inMutation((ctx) =>
      outcome(secrets.rotateKek(ctx, { keyring: "vault" })),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    // The open job keeps its config and when it took it.
    expect((await tables(t)).jobs).toEqual(before);
    await runJobs(t);
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
    expect((await tables(t)).jobs).toEqual([
      expect.objectContaining({ _id: jobId, finished: true }),
    ]);
  });

  test("rotateKek under a config newer than the latest job goes ahead", async () => {
    const app = setup();
    const { t, component, secrets, inAction, inMutation, inQuery } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    await kekRotationNow(app, options(NEXT_ARN), "vault");
    later();
    // A key never seen before: a newer config, not a stale one.
    const newer = client(component, TENANT_ARN);
    const { jobId } = await inMutation((ctx) =>
      newer.rotateKek(ctx, { keyring: "vault" }),
    );
    await runJobs(t);
    expect(await inQuery((ctx) => newer.job(ctx, { jobId }))).toMatchObject({
      done: 1,
      finished: true,
    });
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: TENANT_ARN,
    });
    // It is now the latest job: the previous config is the stale one.
    later();
    const previous = await inMutation((ctx) =>
      outcome(client(component, NEXT_ARN).rotateKek(ctx, { keyring: "vault" })),
    );
    expect(previous).toMatchObject({ code: "invalid_argument" });
    expect((await tables(t)).jobs).toHaveLength(2);
  });

  test("a group made by a call that began before a KEK rotation is refused", async () => {
    const app = setup();
    const { t, fake, component, secrets, inAction } = app;
    // Another group, so the keyring's key has been seen.
    await inAction((ctx) =>
      secrets.put(ctx, {
        tenant: "t0",
        group: "other",
        name: "a",
        value: "x",
        keyring: "vault",
      }),
    );
    // During the put's GenerateDataKey (under ARN), the key changes to
    // NEXT_ARN and its job runs to the end.
    hookKms(
      fake,
      "generate",
      await kekRotation(app, options(NEXT_ARN), "vault"),
    );
    const refused = await inAction((ctx) =>
      outcome(
        secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
      ),
    );
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    expect(refused.message).toContain("was rotated during this call");
    expect(await groupOf(t, ref.tenant, ref.group)).toBeUndefined();
    expect((await tables(t)).jobs).toEqual([
      expect.objectContaining({ finished: true }),
    ]);
    // Called again under the current config, it lands on the new key.
    later();
    await inAction((ctx) =>
      client(component, NEXT_ARN).put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      }),
    );
    expect((await groupOf(t, ref.tenant, ref.group))?.kek).toEqual({
      kind: "aws-kms",
      keyArn: NEXT_ARN,
    });
  });

  test("a put that creates a group counts from when the put began", async () => {
    const app = setup();
    const { t, fake, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
    );
    later();
    // A put to the group: while it unwraps the DEK, the group is deleted
    // and a KEK rotation of its keyring (same config) runs to the end; then
    // time moves on, so the put's second attempt, which creates the group
    // again, starts after the job.
    const rotation = await kekRotation(app, options(), "vault");
    const base = fakeKmsProvider(fake, { random: () => 0 });
    let armed = true;
    registerProvider("aws-kms", {
      ...base,
      async unwrap(pc, b, w) {
        const dek = await base.unwrap(pc, b, w);
        if (armed) {
          armed = false;
          await t.mutation(api.groups.delete, ref);
          await rotation();
          later();
        }
        return dek;
      },
    });
    const refused = await inAction((ctx) =>
      outcome(
        secrets.put(ctx, { ...ref, name: "a", value: "v-b", keyring: "vault" }),
      ),
    );
    expect(armed).toBe(false);
    expect(refused).toMatchObject({
      code: "invalid_argument",
      keyring: "vault",
    });
    expect(refused.message).toContain("was rotated during this call");
    expect(await groupOf(t, ref.tenant, ref.group)).toBeUndefined();
  });

  test("a group made under a config older than a finished job is refused", async () => {
    const app = setup();
    const { t, component, secrets, inAction } = app;
    await inAction((ctx) =>
      secrets.put(ctx, {
        tenant: "t0",
        group: "other",
        name: "a",
        value: "x",
        keyring: "vault",
      }),
    );
    later();
    await kekRotationNow(app, options(NEXT_ARN), "vault");
    later();
    // A stale deploy, still on ARN, makes a new group: by a put, and by
    // `createGroup`.
    const stale = await inAction(async (ctx) => [
      await outcome(
        secrets.put(ctx, { ...ref, name: "a", value: "v-a", keyring: "vault" }),
      ),
      await outcome(
        secrets.createGroup(ctx, { group: "fresh", keyring: "vault" }),
      ),
    ]);
    for (const r of stale) {
      expect(r).toMatchObject({ code: "invalid_argument", keyring: "vault" });
      expect(r.message).toContain("with a key a later rotation replaced");
    }
    expect((await tables(t)).groups.map((g) => g.group)).toEqual(["other"]);
    // Under the current config both go ahead, on the new key.
    const next = client(component, NEXT_ARN);
    await inAction(async (ctx) => {
      await next.put(ctx, {
        ...ref,
        name: "a",
        value: "v-a",
        keyring: "vault",
      });
      await next.createGroup(ctx, { group: "fresh", keyring: "vault" });
    });
    expect(
      (await tables(t)).groups.map((g) => [g.group, g.kek.keyArn]),
    ).toEqual([
      ["other", NEXT_ARN],
      [ref.group, NEXT_ARN],
      ["fresh", NEXT_ARN],
    ]);
  });

  test("env keyrings: a KEK rotation during the call refuses it, whatever its config", async () => {
    // The component on its own, with env keyrings `app` and `spare`; the
    // jobs run under a config that declares one more keyring.
    const spare1 = `spare:1:${toBase64(KEKS.v3)}`;
    vi.stubEnv("SECRETS_KEKS", `${keks(1)},${spare1}`);
    const t = convexTest(schema, componentModules);
    const mine = await buildConfig({
      keyrings: { app: { kek: "env" }, spare: { kek: "env" } },
    });
    const theirs = await buildConfig({
      keyrings: {
        app: { kek: "env" },
        spare: { kek: "env" },
        extra: { kek: "env" },
      },
    });
    expect(theirs.hash).not.toBe(mine.hash);
    await t.action(api.secrets.putAction, {
      ...mine,
      ...ref,
      name: "a",
      value: "v-a",
      keyring: "app",
    });
    /** Adds `entry` to `SECRETS_KEKS` and rotates `keyring` under `theirs`. */
    const rotate = async (entries: string, keyring: string) => {
      later();
      vi.stubEnv("SECRETS_KEKS", entries);
      await t.mutation(api.rotation.rotateKek, { ...theirs, keyring });
      await runJobs(t);
    };
    // `app` gets a version 2, and its KEK rotation runs, during the DEK
    // rotation; then `spare` gets a version 2 during the move.
    let armed: "app" | "spare" | null = "app";
    registerProvider("env", {
      ...envProvider,
      async generate(pc, b) {
        const made = await envProvider.generate(pc, b);
        if (armed === "app") {
          armed = null;
          await rotate(`${keks(1, 2)},${spare1}`, "app");
        }
        return made;
      },
      async wrap(pc, b, dek) {
        const wrapped = await envProvider.wrap(pc, b, dek);
        if (armed === "spare") {
          armed = null;
          await rotate(
            `${keks(1, 2)},${spare1},spare:2:${toBase64(KEKS.v1)}`,
            "spare",
          );
        }
        return wrapped;
      },
    });
    const refusal = async (p: Promise<unknown>) => {
      const e = fromConvexError(
        await p.then(
          () => null,
          (err: unknown) => err,
        ),
      );
      if (!(e instanceof SecretsError)) throw e;
      return { code: e.code, keyring: e.keyring, message: e.message };
    };
    const group = () => t.run((ctx) => ctx.db.query("groups").first());
    const before = await group();
    expect(
      await refusal(t.action(api.rotation.rotateGroup, { ...mine, ...ref })),
    ).toMatchObject({ code: "invalid_argument", keyring: "app" });
    // Where the job put it: version 2, its DEK unchanged.
    expect(await group()).toMatchObject({
      keyring: "app",
      kek: { kind: "env", version: 2 },
      dekVersion: before?.dekVersion,
    });
    armed = "spare";
    const moved = await refusal(
      t.action(api.rotation.moveGroup, { ...mine, ...ref, to: "spare" }),
    );
    expect(armed).toBe(null);
    expect(moved).toMatchObject({ code: "invalid_argument", keyring: "spare" });
    expect(moved.message).toContain("was rotated during this call");
    expect((await group())?.keyring).toBe("app");
    // Called again, each goes ahead under the new versions.
    later();
    expect(
      await t.action(api.rotation.rotateGroup, { ...mine, ...ref }),
    ).toEqual({ dekVersion: (before?.dekVersion ?? 0) + 1 });
    await t.action(api.rotation.moveGroup, { ...mine, ...ref, to: "spare" });
    expect((await group())?.kek).toEqual({ kind: "env", version: 2 });
    expect((await group())?.keyring).toBe("spare");
    expect(await t.query(api.secrets.get, { ...ref, name: "a" })).toMatchObject(
      { ok: true, value: "v-a" },
    );
  });
});
