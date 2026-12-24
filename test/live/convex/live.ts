import { ConvexError, v } from "convex/values";
import type {
  GroupRef,
  JobStatus,
  Secrets,
} from "../../../src/client/index.js";
import { internal } from "./_generated/api";
import {
  type ActionCtx,
  internalAction,
  internalMutation,
  internalQuery,
  query,
} from "./_generated/server";
import {
  CAUSES_NOTE,
  checkSummary,
  client,
  keys,
  kmsRing,
  label,
  Run,
  runId,
  sameSecret,
  sha256,
  sleep,
  testValue,
} from "./harness";

/**
 * Task 14's live steps 1–5, one internal action each, run by the
 * orchestrator from `test/live` with `bunx convex run live:stepN '<args>'` (see
 * `test/live/README.md`). Each returns JSON for `docs/verified-live.md`:
 * what ran, each operation's outcome (ok, or its error code and causes) and
 * latency, counts, and whether the step's expectations held (`pass`). Test
 * values are random, made here and compared here (`matches`): no value, data
 * key, ciphertext or credential is returned, EXCEPT by `step5`, whose job is
 * to release a data key (see there).
 *
 * Keyrings are named `lt-…` and carry the fixed context `{ instance: "lt-1" }`,
 * which the live IAM policy requires (`lt-2` in step 2, which it refuses).
 * Groups are fresh per run (`<step>-<runId>`), most under a tenant, so
 * CloudTrail shows `cs:keyring`, `cs:group`, `cs:tenant` and `instance`.
 */

type Ctx = ActionCtx;

/** Puts a fresh random value under each name; the values stay in memory. */
async function putAll(
  ctx: Ctx,
  run: Run,
  s: Secrets,
  ref: GroupRef,
  names: string[],
  opts: { keyring?: string; store?: boolean; tag?: string } = {},
): Promise<Map<string, string>> {
  const values = new Map<string, string>();
  for (const name of names) {
    const value = testValue();
    const put = await run.op(`${opts.tag ?? ""}put ${name}`, () =>
      s.put(ctx, {
        ...ref,
        name,
        value,
        hint: "last4",
        ...(opts.keyring === undefined ? {} : { keyring: opts.keyring }),
      }),
    );
    if (put.ok) {
      values.set(name, value);
      if (opts.store) {
        await ctx.runMutation(internal.live.saveExpected, {
          ...ref,
          name,
          sha256: await sha256(value),
        });
      }
    }
  }
  return values;
}

/** Reads each value back and compares it here; true when all match. */
async function readBack(
  ctx: Ctx,
  run: Run,
  s: Secrets,
  ref: GroupRef,
  values: Map<string, string>,
  tag = "get",
): Promise<boolean> {
  let all = values.size > 0;
  for (const [name, value] of values) {
    const got = await run.op(
      `${tag} ${name}`,
      () => s.get(ctx, { ...ref, name }),
      (r) => ({ found: r.ok, matches: r.ok && r.value === value }),
    );
    all &&= got.ok && got.value.ok && got.value.value === value;
  }
  return all;
}

/** Polls a rotation job until it finishes or `deadline` (ms epoch) passes. */
async function waitJob(
  ctx: Ctx,
  s: Secrets,
  jobId: string,
  deadline: number,
): Promise<JobStatus | null> {
  for (;;) {
    const job = await s.job(ctx, { jobId });
    if (job === null || job.finished || job.error !== undefined) return job;
    if (Date.now() >= deadline) return job;
    await sleep(1500);
  }
}

const jobSummary = (j: JobStatus | null) =>
  j === null
    ? { job: null }
    : {
        finished: j.finished,
        done: j.done,
        unavailableCount: j.unavailableCount,
        unavailable: j.unavailable,
        ...(j.error === undefined ? {} : { error: j.error }),
        runMs:
          j.finishedAt === undefined ? undefined : j.finishedAt - j.startedAt,
      };

/** The recording callback's calls for these keyrings since `since`, keys labelled. */
async function kmsCallsSince(ctx: Ctx, keyrings: string[], since: number) {
  const rows = await ctx.runQuery(internal.live.callsSince, {
    keyrings,
    since,
  });
  return rows.map((r) => ({
    at: r.at,
    keyring: r.keyring,
    purpose: r.purpose,
    key: label(r.keyArn),
  }));
}

// ---------------------------------------------------------------------------
// Step 1: a round trip on a KMS keyring
// ---------------------------------------------------------------------------

/**
 * `createGroup`, `put`, `get`, `list` and `check` on `lt-a` (key A,
 * `{ instance: "lt-1" }`): one group under a tenant made by `createGroup`,
 * one single-tenant group made by a `put` with `keyring`.
 */
export const step1 = internalAction({
  args: {},
  returns: v.any(),
  handler: async (ctx) => {
    const id = runId();
    const run = new Run("step1", id);
    const s = client({ "lt-a": kmsRing(keys().A) });
    const tenant = `lt-tenant-${id}`;
    const withTenant = { tenant, group: `lt1-${id}` };
    const single = { group: `lt1s-${id}` };

    const created = await run.op(
      "createGroup (tenant)",
      () => s.createGroup(ctx, { ...withTenant, keyring: "lt-a" }),
      (r) => ({ created: r.created, dekVersion: r.dekVersion }),
    );
    const v1 = await putAll(ctx, run, s, withTenant, ["alpha", "beta"]);
    const v2 = await putAll(ctx, run, s, single, ["gamma"], {
      keyring: "lt-a",
    });
    const read1 = await readBack(ctx, run, s, withTenant, v1);
    const read2 = await readBack(ctx, run, s, single, v2);
    const listed = await run.op(
      "list (tenant group)",
      () => s.list(ctx, withTenant),
      (r) => ({ count: r.length, names: r.map((x) => x.name).sort() }),
    );
    const checked = await run.op(
      "check lt-a",
      () => s.check(ctx, { keyring: "lt-a" }),
      (r) => ({ report: checkSummary(r) }),
    );

    run.expect("createGroup created", created.ok && created.value.created);
    run.expect("values read back", read1 && read2);
    run.expect("list has 2 names", listed.ok && listed.value.length === 2);
    run.expect("check ok", checked.ok && checked.value.every((r) => r.ok));
    return run.result({
      keyring: "lt-a",
      key: "A",
      context: { instance: "lt-1" },
      groups: [withTenant, single],
      secretsPut: v1.size + v2.size,
    });
  },
});

// ---------------------------------------------------------------------------
// Step 2: another fixed context value, refused by IAM
// ---------------------------------------------------------------------------

/**
 * `lt-b2`: key A with `{ instance: "lt-2" }`, which the IAM policy doesn't
 * allow. `createGroup` (GenerateDataKey) must be refused with
 * `access_denied`, and `check()` must list the context condition among its
 * causes. As a control in the same call, `check()` on `lt-a` (same key,
 * same credentials, only `instance` differs) must pass: that difference,
 * not the cause list, is the evidence (`note`).
 */
export const step2 = internalAction({
  args: {},
  returns: v.any(),
  handler: async (ctx) => {
    const id = runId();
    const run = new Run("step2", id);
    const { A } = keys();
    const s = client({
      "lt-a": kmsRing(A),
      "lt-b2": kmsRing(A, { instance: "lt-2" }),
    });
    const ref = { tenant: `lt-tenant-${id}`, group: `lt2-${id}` };

    const created = await run.op("createGroup", () =>
      s.createGroup(ctx, { ...ref, keyring: "lt-b2" }),
    );
    const checked = await run.op(
      "check lt-b2",
      () => s.check(ctx, { keyring: "lt-b2" }),
      (r) => ({ report: checkSummary(r) }),
    );
    const report = checked.ok ? checkSummary(checked.value)[0] : undefined;
    const control = await run.op(
      "check lt-a (control: only instance differs)",
      () => s.check(ctx, { keyring: "lt-a" }),
      (r) => ({ report: checkSummary(r) }),
    );

    run.expect(
      "createGroup refused with access_denied",
      !created.ok && created.failure.code === "access_denied",
    );
    run.expect("check not ok", report?.ok === false);
    run.expect(
      "check lists the context condition",
      report?.contextCauseListed === true,
    );
    run.expect(
      "control: check lt-a ok",
      control.ok && control.value.every((r) => r.ok),
    );
    return run.result({
      note: CAUSES_NOTE,
      keyring: "lt-b2",
      key: "A",
      context: { instance: "lt-2" },
      group: ref,
      createCauses: created.ok ? null : (created.failure.causes ?? null),
      checkCauses: report?.causes ?? null,
    });
  },
});

// ---------------------------------------------------------------------------
// Step 3: the IAM policy names the alias ARN
// ---------------------------------------------------------------------------

/**
 * `check()` and a round trip on `lt-a`, run while the orchestrator has the
 * IAM user's inline policy swapped to name the alias ARN (`expect: "refused"`,
 * the default): both must be refused, and `check()` must list the alias
 * cause. Run again after restoring the policy with `expect: "ok"`.
 */
export const step3 = internalAction({
  args: { expect: v.optional(v.union(v.literal("refused"), v.literal("ok"))) },
  returns: v.any(),
  handler: async (ctx, { expect = "refused" }) => {
    const id = runId();
    const run = new Run("step3", id);
    const s = client({ "lt-a": kmsRing(keys().A) });
    const ref = { tenant: `lt-tenant-${id}`, group: `lt3-${id}` };

    const checked = await run.op(
      "check lt-a",
      () => s.check(ctx, { keyring: "lt-a" }),
      (r) => ({ report: checkSummary(r) }),
    );
    const report = checked.ok ? checkSummary(checked.value)[0] : undefined;
    const created = await run.op(
      "createGroup",
      () => s.createGroup(ctx, { ...ref, keyring: "lt-a" }),
      (r) => ({ created: r.created }),
    );
    let read = false;
    if (created.ok) {
      const values = await putAll(ctx, run, s, ref, ["alpha"]);
      read = await readBack(ctx, run, s, ref, values);
    }

    if (expect === "refused") {
      run.expect(
        "createGroup refused with access_denied",
        !created.ok && created.failure.code === "access_denied",
      );
      run.expect("check not ok", report?.ok === false);
      run.expect(
        "check lists the alias cause",
        report?.aliasCauseListed === true,
      );
    } else {
      run.expect("check ok", report?.ok === true);
      run.expect("round trip ok", read);
    }
    return run.result({
      note: CAUSES_NOTE,
      expect,
      keyring: "lt-a",
      key: "A",
      group: ref,
      refused: !created.ok,
      createCode: created.ok ? null : created.failure.code,
      createCauses: created.ok ? null : (created.failure.causes ?? null),
      checkCauses: report?.causes ?? null,
    });
  },
});

// ---------------------------------------------------------------------------
// Step 4: KEK rotation and moves
// ---------------------------------------------------------------------------

const vPart = v.union(
  v.literal("rotate"),
  v.literal("moveKms"),
  v.literal("moveEnv"),
);
type Part = "rotate" | "moveKms" | "moveEnv";

/**
 * (a) `rotate`: a fresh keyring `lt-r<runId>` on key A, a group with two
 * values; the keyring re-declared on key B and `rotateKek` run, the job
 * awaited; the values read back; then a
 * confirming second `rotateKek`, which must re-wrap nothing (no
 * `kek_rotated` event since it started). The keyring is fresh per run: a
 * key a rotation replaced can't be returned to on that keyring.
 * (b) `moveKms`: a group moved from `lt-ma` (key A) to `lt-mb` (key B).
 * (c) `moveEnv`: a group moved from the env keyring `lt-env`
 * (`SECRETS_KEKS`) to `lt-mb`.
 *
 * These keyrings use the recording callback, so the result lists the
 * credential purposes asked (`rewrap` = ReEncrypt; `unwrap`+`wrap` =
 * Decrypt+Encrypt) and the key each read unwrapped under. The parts touch
 * disjoint keyrings, so no move overlaps the rotation; run them all
 * (default) or one at a time with `parts`. Both job waits share one
 * deadline, `waitMs` (default 4 minutes, at most 7.5) from the action's
 * start, so the action stays well under Convex's 600 s limit. If the job
 * outlasts it, the result says so with its `jobId`: poll `live:jobStatus`, then
 * `live:verifyGroup` reads the values back against their stored hashes.
 */
export const step4 = internalAction({
  args: { parts: v.optional(v.array(vPart)), waitMs: v.optional(v.number()) },
  returns: v.any(),
  handler: async (ctx, a) => {
    const parts: Part[] = a.parts ?? ["rotate", "moveKms", "moveEnv"];
    const waitMs = Math.min(a.waitMs ?? 240_000, 450_000);
    const id = runId();
    const run = new Run("step4", id);
    const deadline = run.started + waitMs;
    const { A, B } = keys();
    const tenant = `lt-tenant-${id}`;
    const details: Record<string, unknown> = { parts };

    if (parts.includes("rotate")) {
      const ring = `lt-r${id}`;
      const ref = { tenant, group: `lt4r-${id}` };
      const onA = client({ [ring]: kmsRing(A, { recorded: true }) });
      const onB = client({ [ring]: kmsRing(B, { recorded: true }) });
      await run.op(`rotate: createGroup on ${ring} (A)`, () =>
        onA.createGroup(ctx, { ...ref, keyring: ring }),
      );
      const values = await putAll(ctx, run, onA, ref, ["alpha", "beta"], {
        store: true,
        tag: "rotate: ",
      });
      const before = await readBack(ctx, run, onA, ref, values, "rotate: get");

      const rotateAt = Date.now();
      const started = await run.op(
        `rotate: rotateKek ${ring} (to B)`,
        () => onB.rotateKek(ctx, { keyring: ring }),
        (r) => ({ jobId: r.jobId }),
      );
      let job: JobStatus | null = null;
      if (started.ok) {
        const waited = await run.op(
          "rotate: job (wait)",
          () => waitJob(ctx, onB, started.value.jobId, deadline),
          jobSummary,
        );
        job = waited.ok ? waited.value : null;
      }
      const jobEndAt = Date.now();
      const finished = job?.finished === true && job.error === undefined;

      let after = false;
      let confirm: JobStatus | null = null;
      let rotatedFirst = 0;
      let rotatedSecond = 0;
      if (finished && job !== null) {
        const firstAt = job.startedAt;
        after = await readBack(ctx, run, onB, ref, values, "rotate: get after");
        const second = await run.op(
          `rotate: rotateKek ${ring} again (confirming pass)`,
          () => onB.rotateKek(ctx, { keyring: ring }),
          (r) => ({ jobId: r.jobId }),
        );
        if (second.ok) {
          const waited = await run.op(
            "rotate: confirming job (wait)",
            () => waitJob(ctx, onB, second.value.jobId, deadline),
            jobSummary,
          );
          confirm = waited.ok ? waited.value : null;
        }
        const events = await run.op(
          "rotate: events",
          () => onB.events(ctx, { tenant, limit: 200 }),
          (r) => ({ count: r.page.length }),
        );
        if (events.ok) {
          const rotated = events.value.page.filter(
            (e) => e.kind === "kek_rotated" && e.keyring === ring,
          );
          const secondAt = confirm?.startedAt ?? Number.POSITIVE_INFINITY;
          rotatedFirst = rotated.filter(
            (e) => e.at >= firstAt && e.at < secondAt,
          ).length;
          rotatedSecond = rotated.filter((e) => e.at >= secondAt).length;
        }
      }
      const calls = await kmsCallsSince(ctx, [ring], run.started);
      const duringJob = calls.filter(
        (c) => c.at >= rotateAt && c.at <= jobEndAt,
      );
      const readsAfter = calls.filter(
        (c) => c.at > jobEndAt && c.purpose === "unwrap",
      );
      const reEncrypt =
        duringJob.some((c) => c.purpose === "rewrap") &&
        !duringJob.some((c) => c.purpose === "unwrap" || c.purpose === "wrap");

      run.expect("rotate: values read before", before);
      run.expect(
        "rotate: job finished, none unavailable",
        finished && job?.unavailableCount === 0,
      );
      run.expect("rotate: by ReEncrypt", reEncrypt);
      run.expect("rotate: values read after", after);
      run.expect(
        "rotate: reads after unwrap under key B",
        readsAfter.length > 0 && readsAfter.every((c) => c.key === "B"),
      );
      run.expect(
        "rotate: confirming pass re-wrapped nothing",
        confirm?.finished === true && rotatedSecond === 0,
      );
      details.rotate = {
        keyring: ring,
        from: "A",
        to: "B",
        group: ref,
        jobId: started.ok ? started.value.jobId : null,
        job: jobSummary(job),
        confirmingJob: jobSummary(confirm),
        kekRotatedEvents: {
          firstPass: rotatedFirst,
          confirmingPass: rotatedSecond,
        },
        reEncryptUsed: reEncrypt,
        credentialPurposes: calls.map((c) => `${c.purpose}:${c.key}`),
      };
    }

    if (parts.includes("moveKms")) {
      const ref = { tenant, group: `lt4m-${id}` };
      const s = client({
        "lt-ma": kmsRing(A, { recorded: true }),
        "lt-mb": kmsRing(B, { recorded: true }),
      });
      const since = Date.now();
      await run.op("moveKms: createGroup on lt-ma (A)", () =>
        s.createGroup(ctx, { ...ref, keyring: "lt-ma" }),
      );
      const values = await putAll(ctx, run, s, ref, ["alpha", "beta"], {
        tag: "moveKms: ",
      });
      const moved = await run.op("moveKms: moveGroup lt-ma -> lt-mb", () =>
        s.moveGroup(ctx, { ...ref, to: "lt-mb" }),
      );
      const movedAt = Date.now();
      const read = await readBack(
        ctx,
        run,
        s,
        ref,
        values,
        "moveKms: get after",
      );
      const calls = await kmsCallsSince(ctx, ["lt-ma", "lt-mb"], since);
      const readsAfter = calls.filter(
        (c) => c.at > movedAt && c.purpose === "unwrap",
      );
      run.expect("moveKms: moved", moved.ok);
      run.expect("moveKms: values read after", read);
      run.expect(
        "moveKms: reads after unwrap on lt-mb under key B",
        readsAfter.length > 0 &&
          readsAfter.every((c) => c.keyring === "lt-mb" && c.key === "B"),
      );
      details.moveKms = {
        from: "lt-ma (A)",
        to: "lt-mb (B)",
        group: ref,
        credentialPurposes: calls.map(
          (c) => `${c.keyring}:${c.purpose}:${c.key}`,
        ),
      };
    }

    if (parts.includes("moveEnv")) {
      const ref = { tenant, group: `lt4e-${id}` };
      const s = client({
        "lt-env": { kek: "env" },
        "lt-mb": kmsRing(B, { recorded: true }),
      });
      const since = Date.now();
      await run.op("moveEnv: createGroup on lt-env", () =>
        s.createGroup(ctx, { ...ref, keyring: "lt-env" }),
      );
      const values = await putAll(ctx, run, s, ref, ["alpha", "beta"], {
        tag: "moveEnv: ",
      });
      const moved = await run.op("moveEnv: moveGroup lt-env -> lt-mb", () =>
        s.moveGroup(ctx, { ...ref, to: "lt-mb" }),
      );
      const movedAt = Date.now();
      const read = await readBack(
        ctx,
        run,
        s,
        ref,
        values,
        "moveEnv: get after",
      );
      const calls = await kmsCallsSince(ctx, ["lt-mb"], since);
      const readsAfter = calls.filter(
        (c) => c.at > movedAt && c.purpose === "unwrap",
      );
      run.expect("moveEnv: moved", moved.ok);
      run.expect("moveEnv: values read after", read);
      run.expect(
        "moveEnv: reads after unwrap on lt-mb under key B",
        readsAfter.length > 0 && readsAfter.every((c) => c.key === "B"),
      );
      details.moveEnv = {
        from: "lt-env (SECRETS_KEKS)",
        to: "lt-mb (B)",
        group: ref,
        credentialPurposes: calls.map(
          (c) => `${c.keyring}:${c.purpose}:${c.key}`,
        ),
      };
    }
    return run.result(details);
  },
});

/** A rotation job's status, for a step-4 job that outlasted its wait. */
export const jobStatus = internalAction({
  args: { jobId: v.string() },
  returns: v.any(),
  handler: async (ctx, { jobId }) => {
    const s = client({ "lt-env": { kek: "env" } });
    return jobSummary(await s.job(ctx, { jobId }));
  },
});

/**
 * Reads a group's values back against the hashes stored when they were put
 * (step 4's rotated group): `keyring` declared on key `key`.
 */
export const verifyGroup = internalAction({
  args: {
    keyring: v.string(),
    key: v.union(v.literal("A"), v.literal("B")),
    group: v.string(),
    tenant: v.optional(v.string()),
  },
  returns: v.any(),
  handler: async (ctx, a) => {
    const run = new Run("verifyGroup", runId());
    const s = client({
      [a.keyring]: kmsRing(keys()[a.key], { recorded: true }),
    });
    const ref = {
      group: a.group,
      ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
    };
    const want = await ctx.runQuery(internal.live.expectedFor, ref);
    let all = want.length > 0;
    for (const w of want) {
      const got = await run.op(`get ${w.name}`, () =>
        s.get(ctx, { ...ref, name: w.name }),
      );
      const matches =
        got.ok && got.value.ok && (await sha256(got.value.value)) === w.sha256;
      const last = run.ops[run.ops.length - 1];
      if (last) last.matches = matches;
      all &&= matches;
    }
    run.expect("values read back", all);
    return run.result({ keyring: a.keyring, key: a.key, group: ref });
  },
});

// ---------------------------------------------------------------------------
// Step 5: release, opened outside Convex
// ---------------------------------------------------------------------------

/** Groups `sealedFor` serves: step 5's only. */
const STEP5_PREFIX = "lt5-";

/**
 * **RETURNS A DATA KEY, BY DESIGN.** Step 5 tests `releaseKey`: it makes a
 * group on the releasable keyring `lt-rel` (key A), puts three random
 * values, releases the group's DEK (purpose `live-test`) and returns
 * `release: { group, tenant, key, expected }`, where `key` is the released
 * `ReleasedKey` (the DEK, base64) and `expected` each value's SHA-256. The
 * output must go straight into `test/live/open-sealed.ts` through a pipe
 * (from `test/live`: `bunx convex run live:step5 | bun open-sealed.ts`,
 * as one command with the token; see the README), never to a
 * terminal, a file or a log. The key opens only this throwaway group.
 */
export const step5 = internalAction({
  args: {},
  returns: v.any(),
  handler: async (ctx) => {
    const id = runId();
    const run = new Run("step5", id);
    const s = client({ "lt-rel": kmsRing(keys().A, { releasable: true }) });
    const ref = { tenant: `lt-tenant-${id}`, group: `${STEP5_PREFIX}${id}` };
    await run.op("createGroup on lt-rel", () =>
      s.createGroup(ctx, { ...ref, keyring: "lt-rel" }),
    );
    const values = await putAll(ctx, run, s, ref, ["alpha", "beta", "gamma"]);
    const expected: Record<string, string> = {};
    for (const [name, value] of values) expected[name] = await sha256(value);
    const released = await run.op(
      "releaseKey (purpose live-test)",
      () => s.releaseKey(ctx, { ...ref, purpose: "live-test" }),
      (r) => ({ dekVersion: r.dekVersion, formatVersion: r.formatVersion }),
    );
    run.expect("released", released.ok);
    run.expect("3 values put", values.size === 3);
    return run.result({
      keyring: "lt-rel",
      key: "A",
      release: released.ok ? { ...ref, key: released.value, expected } : null,
    });
  },
});

/**
 * The group's `sealed` records (ciphertexts, never plaintext), for
 * `open-sealed.ts`, which runs outside Convex and so can call only a public
 * function. Guarded: refused unless `LIVETEST_SEALED_TOKEN` is set (at least
 * 32 characters) and `token` equals it (compared by hash, in fixed time),
 * and only for step 5's groups. Without the released key the records are
 * useless; the token keeps even them to the live test.
 */
export const sealedFor = query({
  args: {
    token: v.string(),
    group: v.string(),
    tenant: v.optional(v.string()),
  },
  returns: v.any(),
  handler: async (ctx, a) => {
    const token = process.env.LIVETEST_SEALED_TOKEN;
    if (!token || token.length < 32) {
      throw new ConvexError("sealedFor is off: LIVETEST_SEALED_TOKEN is unset");
    }
    if (!(await sameSecret(a.token, token))) {
      throw new ConvexError("sealedFor refused: wrong token");
    }
    if (!a.group.startsWith(STEP5_PREFIX)) {
      throw new ConvexError(`sealedFor serves only ${STEP5_PREFIX}* groups`);
    }
    const s = client({ "lt-env": { kek: "env" } });
    return await s.sealed(ctx, {
      group: a.group,
      ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
    });
  },
});

// ---------------------------------------------------------------------------
// The app's own rows
// ---------------------------------------------------------------------------

export const saveExpected = internalMutation({
  args: {
    tenant: v.optional(v.string()),
    group: v.string(),
    name: v.string(),
    sha256: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, a) => {
    await ctx.db.insert("expected", a);
    return null;
  },
});

export const expectedFor = internalQuery({
  args: { group: v.string(), tenant: v.optional(v.string()) },
  returns: v.array(v.object({ name: v.string(), sha256: v.string() })),
  handler: async (ctx, a) => {
    const rows = await ctx.db
      .query("expected")
      .withIndex("by_group", (q) => q.eq("group", a.group))
      .collect();
    return rows
      .filter((r) => r.tenant === a.tenant)
      .map((r) => ({ name: r.name, sha256: r.sha256 }));
  },
});

export const callsSince = internalQuery({
  args: { keyrings: v.array(v.string()), since: v.number() },
  returns: v.array(
    v.object({
      at: v.number(),
      keyring: v.string(),
      purpose: v.string(),
      keyArn: v.string(),
    }),
  ),
  handler: async (ctx, a) => {
    const out = [];
    for (const keyring of a.keyrings) {
      const rows = await ctx.db
        .query("kmsCalls")
        .withIndex("by_keyring_at", (q) =>
          q.eq("keyring", keyring).gte("at", a.since),
        )
        .collect();
      out.push(
        ...rows.map((r) => ({
          at: r.at,
          keyring: r.keyring,
          purpose: r.purpose,
          keyArn: r.keyArn,
        })),
      );
    }
    return out.sort((x, y) => x.at - y.at);
  },
});
