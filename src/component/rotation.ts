import { v } from "convex/values";
import { sealValue } from "../crypto/envelope.js";
import { providerFor } from "../providers/registry.js";
import { fromConvexError } from "../shared/convexErrors.js";
import { SecretsError } from "../shared/errors.js";
import { keyringTarget } from "../shared/names.js";
import {
  type JobStatus,
  MAX_SECRETS_PER_GROUP,
  MAX_UNAVAILABLE_LISTED,
  ROTATION_PAGE,
  type SecretsConfig,
  type UnavailableGroup,
} from "../shared/types.js";
import {
  vJobStatus,
  vKekRef,
  vUnavailableGroup,
} from "../shared/validators.js";
import { internal } from "./_generated/api.js";
import type { Doc, Id } from "./_generated/dataModel.js";
import {
  type ActionCtx,
  action,
  internalAction,
  internalMutation,
  internalQuery,
  type MutationCtx,
  mutation,
  query,
} from "./_generated/server.js";
import {
  configForRow,
  keyFirstSeen,
  recordConfig,
  recordKeySeen,
} from "./config.js";
import { recordEvent } from "./events.js";
import {
  actionContext,
  assertGroupRef,
  bindingOf,
  boundary,
  configArgs,
  declaredKeyring,
  dekInAction,
  describeGroup,
  findGroup,
  type GroupRow,
  groupArgs,
  groupFields,
  groupFieldsOf,
  wrappedOf,
} from "./groups.js";
import { openSecret, refOf, withDek } from "./secrets.js";

/**
 * Rotation and moves. KEK rotation (`rotateKek`) is a job on the scheduler:
 * pages of at most `ROTATION_PAGE` groups, each re-wrapped with its DEK
 * unchanged, one page at a time, resumable. DEK rotation (`rotateGroup`)
 * and moves (`moveGroup`) change one group in one action, and a failed one
 * is simply called again. Every write checks the group is as it was read,
 * and theirs that no KEK rotation started during the call or replaced the
 * key its config names (`assertKeyCurrent`).
 */

/** How many times a step re-reads a group that changed under it. */
const MAX_ATTEMPTS = 3;

/**
 * A failure as a job row keeps it: its code and message (identifiers
 * only). Anything else is not echoed (its text may hold anything): only
 * the group it happened on, when there was one.
 */
function reasonOf(e: unknown, at?: { tenant?: string; group: string }): string {
  const err = fromConvexError(e);
  if (err instanceof SecretsError) return `${err.code}: ${err.message}`;
  return at === undefined
    ? "unexpected error"
    : `unexpected error while re-wrapping ${describeGroup(at)}`;
}

// ---------------------------------------------------------------------------
// KEK rotation: the job
// ---------------------------------------------------------------------------

/**
 * Starts re-wrapping every group of `keyring` under the key new wraps use
 * now, as a job: the keyring's unfinished job if it has one (its error
 * cleared, under this call's config), else a new one. Schedules a page
 * either way; a page that finds another already advanced the job stops, so
 * a job never runs twice over.
 */
export const rotateKek = mutation({
  args: { ...configArgs, keyring: v.string() },
  returns: v.object({ jobId: v.string() }),
  handler: (ctx, a) =>
    boundary(async () => {
      declaredKeyring(a.config, a.keyring);
      await recordConfig(ctx, a.config, a.hash);
      await recordKeySeen(ctx, a.config, a.keyring);
      const open = await ctx.db
        .query("jobs")
        .withIndex("by_keyring_finished", (q) =>
          q.eq("keyring", a.keyring).eq("finished", false),
        )
        .first();
      let jobId: Id<"jobs">;
      if (open !== null) {
        jobId = open._id;
        await ctx.db.patch(jobId, {
          configHash: a.hash,
          configAt: Date.now(),
          error: undefined,
        });
      } else {
        const now = Date.now();
        jobId = await ctx.db.insert("jobs", {
          kind: "rotateKek",
          keyring: a.keyring,
          configHash: a.hash,
          done: 0,
          unavailable: [],
          unavailableCount: 0,
          finished: false,
          startedAt: now,
          configAt: now,
        });
      }
      await ctx.scheduler.runAfter(0, internal.rotation.page, { jobId });
      return { jobId };
    }),
});

/**
 * The job's keyring, cursor, config and config hash, for a page; null when
 * gone or finished.
 */
export const pageStart = internalQuery({
  args: { jobId: v.id("jobs") },
  handler: (ctx, { jobId }) =>
    // A config never recorded is `not_found`, as the page's error.
    boundary(async () => {
      const job = await ctx.db.get(jobId);
      if (job === null || job.finished) return null;
      return {
        keyring: job.keyring,
        cursor: job.cursor ?? null,
        hash: job.configHash,
        config: await configForRow(ctx, job),
      };
    }),
});

/** At most `numItems` groups of `keyring`, in creation order, from `cursor`. */
export const groupsPage = internalQuery({
  args: {
    keyring: v.string(),
    cursor: v.union(v.string(), v.null()),
    numItems: v.number(),
  },
  handler: async (ctx, a) => {
    const page = await ctx.db
      .query("groups")
      .withIndex("by_keyring", (q) => q.eq("keyring", a.keyring))
      .paginate({ cursor: a.cursor, numItems: a.numItems });
    return {
      page: page.page,
      continueCursor: page.continueCursor,
      isDone: page.isDone,
    };
  },
});

/** A group row by id, for a step re-reading it. */
export const groupById = internalQuery({
  args: { groupId: v.id("groups") },
  handler: async (ctx, { groupId }) => await ctx.db.get(groupId),
});

/**
 * Where a page stands: its job, the config hash it runs under and the
 * cursor it started from. Its writes land only while the job is still
 * there, unfinished, under that config and at that cursor; otherwise the
 * page was superseded (the job resumed under another config, or another
 * page moved it on) and it stops with nothing more written.
 */
type PageAt = { jobId: Id<"jobs">; hash: string; from: string | null };

const vPageAt = {
  jobId: v.id("jobs"),
  hash: v.string(),
  from: v.union(v.string(), v.null()),
};

/** Whether the page at `at` is still the job's current one. */
function current(
  job: Doc<"jobs"> | null,
  at: { hash: string; from: string | null },
): job is Doc<"jobs"> {
  return (
    job !== null &&
    !job.finished &&
    job.configHash === at.hash &&
    (job.cursor ?? null) === at.from
  );
}

/**
 * One page of a job: each group re-wrapped (or found already on target),
 * a group's own failure listed in the job, never skipped silently. A
 * failure of the page as a whole (the config, KMS unavailable, anything not
 * about one group) writes the job's `error` and leaves it unfinished, to be
 * resumed by `rotateKek`. A page superseded meanwhile stops at once,
 * writing nothing more. Its args are the job id only.
 */
export const page = internalAction({
  args: { jobId: v.id("jobs") },
  returns: v.null(),
  handler: async (ctx, { jobId }) => {
    let at: PageAt | undefined;
    let processing: GroupRow | undefined;
    try {
      const start = await ctx.runQuery(internal.rotation.pageStart, { jobId });
      if (start === null) return null;
      at = { jobId, hash: start.hash, from: start.cursor };
      const groups = await ctx.runQuery(internal.rotation.groupsPage, {
        keyring: start.keyring,
        cursor: start.cursor,
        numItems: ROTATION_PAGE,
      });
      let done = 0;
      const failed: UnavailableGroup[] = [];
      for (const row of groups.page) {
        processing = row;
        let result: Awaited<ReturnType<typeof rekeyGroup>>;
        try {
          result = await rekeyGroup(ctx, start.config, start.keyring, row, at);
        } catch (e) {
          const err = fromConvexError(e);
          // Not about this group: the page fails, and is tried again whole.
          if (
            !(err instanceof SecretsError) ||
            err.code === "kms_unavailable"
          ) {
            throw e;
          }
          failed.push({
            ...(row.tenant === undefined ? {} : { tenant: row.tenant }),
            group: row.group,
            reason: reasonOf(err),
          });
          continue;
        }
        if (result === "superseded") return null;
        if (result !== "gone") done++;
      }
      processing = undefined;
      await ctx.runMutation(internal.rotation.advance, {
        ...at,
        cursor: groups.continueCursor,
        isDone: groups.isDone,
        done,
        failed,
      });
    } catch (e) {
      await ctx.runMutation(internal.rotation.fail, {
        jobId,
        ...(at === undefined ? {} : { hash: at.hash, from: at.from }),
        error: reasonOf(e, processing),
      });
    }
    return null;
  },
});

/**
 * Re-wraps one group under its keyring's current key, its DEK unchanged:
 * `skipped` when already there, `gone` when the group was deleted or moved
 * away meanwhile, `superseded` when the page no longer holds the job (then
 * nothing is written). The write checks the wrapped DEK is the one
 * re-wrapped, else the group is read again, at most `MAX_ATTEMPTS` times.
 */
async function rekeyGroup(
  ctx: ActionCtx,
  config: SecretsConfig,
  keyring: string,
  first: GroupRow,
  at: PageAt,
): Promise<"rotated" | "skipped" | "gone" | "superseded"> {
  let row: GroupRow | null = first;
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    if (attempt > 0) {
      row = await ctx.runQuery(internal.rotation.groupById, {
        groupId: first._id,
      });
    }
    if (row === null || row.keyring !== keyring) return "gone";
    const next = await providerFor(row.kek.kind).rekey(
      actionContext(ctx, config, row.keyring, row.kek.kind, row),
      bindingOf(row),
      wrappedOf(row),
    );
    if (next === null) return "skipped";
    const written = await ctx.runMutation(internal.rotation.rewrapped, {
      ...at,
      groupId: row._id,
      keyring,
      wrappedFrom: row.wrappedDek,
      wrappedDek: next.wrappedDek,
      kek: next.kek,
    });
    if (written !== "changed") return written;
  }
  throw new SecretsError(
    "invalid_argument",
    `${describeGroup(first)} changed during rotation ${MAX_ATTEMPTS} times`,
    groupFields(first),
  );
}

/**
 * Stores a re-wrapped DEK if the page still holds the job (else
 * `superseded`, nothing written) and the group still holds the wrapping
 * that was re-wrapped (else `changed`); `kek_rotated`.
 */
export const rewrapped = internalMutation({
  args: {
    ...vPageAt,
    groupId: v.id("groups"),
    keyring: v.string(),
    wrappedFrom: v.string(),
    wrappedDek: v.string(),
    kek: vKekRef,
  },
  returns: v.union(
    v.literal("rotated"),
    v.literal("changed"),
    v.literal("superseded"),
  ),
  handler: async (ctx, a) => {
    if (!current(await ctx.db.get(a.jobId), a)) return "superseded";
    const row = await ctx.db.get(a.groupId);
    if (
      row === null ||
      row.keyring !== a.keyring ||
      row.wrappedDek !== a.wrappedFrom
    ) {
      return "changed";
    }
    await ctx.db.patch(row._id, {
      wrappedDek: a.wrappedDek,
      kek: a.kek,
      updatedAt: Date.now(),
    });
    await recordEvent(ctx, { kind: "kek_rotated", ...groupFieldsOf(row) });
    return "rotated";
  },
});

/**
 * Records a page (clearing any error a superseded page left) and schedules
 * the next, or finishes the job; only if the page still holds the job
 * (else its work is dropped: false).
 */
export const advance = internalMutation({
  args: {
    ...vPageAt,
    cursor: v.string(),
    isDone: v.boolean(),
    done: v.number(),
    failed: v.array(vUnavailableGroup),
  },
  returns: v.boolean(),
  handler: async (ctx, a) => {
    const job = await ctx.db.get(a.jobId);
    if (!current(job, a)) return false;
    const now = Date.now();
    await ctx.db.patch(a.jobId, {
      cursor: a.cursor,
      done: job.done + a.done,
      unavailable: [...job.unavailable, ...a.failed].slice(
        0,
        MAX_UNAVAILABLE_LISTED,
      ),
      unavailableCount: job.unavailableCount + a.failed.length,
      error: undefined,
      finished: a.isDone,
      ...(a.isDone ? { finishedAt: now } : {}),
    });
    if (!a.isDone) {
      await ctx.scheduler.runAfter(0, internal.rotation.page, {
        jobId: a.jobId,
      });
    }
    return true;
  },
});

/**
 * Writes a failed page's error to the job, which stays unfinished; ignored
 * when the page no longer holds the job (`hash` and `from`, known once the
 * page has read the job; a page that failed before that writes it anyway).
 */
export const fail = internalMutation({
  args: {
    jobId: v.id("jobs"),
    hash: v.optional(v.string()),
    from: v.optional(v.union(v.string(), v.null())),
    error: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, a) => {
    const job = await ctx.db.get(a.jobId);
    if (job === null || job.finished) return null;
    if (
      a.hash !== undefined &&
      !current(job, { hash: a.hash, from: a.from ?? null })
    ) {
      return null;
    }
    await ctx.db.patch(a.jobId, { error: a.error });
    return null;
  },
});

/** A rotation job's progress; null for an id that names no job. */
export const job = query({
  args: { jobId: v.string() },
  returns: v.union(vJobStatus, v.null()),
  handler: async (ctx, a): Promise<JobStatus | null> => {
    const id = ctx.db.normalizeId("jobs", a.jobId);
    if (id === null) return null;
    const row = await ctx.db.get(id);
    if (row === null) return null;
    return {
      id: row._id,
      kind: row.kind,
      keyring: row.keyring,
      done: row.done,
      unavailable: row.unavailable,
      unavailableCount: row.unavailableCount,
      ...(row.error === undefined ? {} : { error: row.error }),
      finished: row.finished,
      startedAt: row.startedAt,
      ...(row.finishedAt === undefined ? {} : { finishedAt: row.finishedAt }),
    };
  },
});

// ---------------------------------------------------------------------------
// A call's key against a KEK rotation
// ---------------------------------------------------------------------------

/** What a `rotateGroup` or `moveGroup` write gets of its call: its config and when it began. */
const vCallAt = { ...configArgs, calledAt: v.number() };

/** When a job took its current config: its start, or its last resume. */
const configTime = (job: Doc<"jobs">) => job.configAt ?? job.startedAt;

/**
 * `invalid_argument` (nothing written) when the call writing `where`'s DEK
 * under `keyring` may undo a KEK rotation. Read against the keyring's
 * latest job (its unfinished one or its newest finished one, whichever
 * took its config later), it refuses when either holds:
 *
 * - **The job started, or resumed, once the call had begun**, under any
 *   config, of any kind: it may have re-wrapped the group, or passed it,
 *   while the call held a DEK wrapped under the key it was replacing (a
 *   running action isn't sure to see a changed `SECRETS_KEKS`, and a
 *   tenant's own KMS key isn't in the config to compare).
 * - **The call's key is one the job replaced**: the call's config declares
 *   the keyring with another key than the job's (`keyringTarget`: kind and
 *   KMS `keyId`; env declarations never differ), and the deployment had
 *   seen the call's key before the job took its config (`keySeen`). That
 *   is a stale deploy, whatever else its config says, wrapping under a key
 *   the job moved groups off. A key never seen before goes ahead.
 *
 * A call that passes both checks records its key as seen, before its
 * write compares the group's revision and wrapped DEK (so also when that
 * compare then finds the group changed); a refused one writes nothing. `rotateGroup` and `moveGroup` don't retry the
 * refusal (reading the group again can't help): their caller calls again.
 */
async function assertKeyCurrent(
  ctx: MutationCtx,
  call: { config: SecretsConfig; hash: string; calledAt: number },
  keyring: string,
  where: { tenant?: string; group: string },
): Promise<void> {
  const open = await ctx.db
    .query("jobs")
    .withIndex("by_keyring_finished", (q) =>
      q.eq("keyring", keyring).eq("finished", false),
    )
    .first();
  const done = await ctx.db
    .query("jobs")
    .withIndex("by_keyring_finished", (q) =>
      q.eq("keyring", keyring).eq("finished", true),
    )
    .order("desc")
    .first();
  const latest =
    open === null || (done !== null && configTime(done) > configTime(open))
      ? done
      : open;
  if (latest !== null) {
    const fields = groupFields({ ...where, keyring });
    if (configTime(latest) >= call.calledAt) {
      throw new SecretsError(
        "invalid_argument",
        `${describeGroup(where)} was not written: the key of keyring "${keyring}" was rotated during this call; call again`,
        fields,
      );
    }
    const seen = await keyFirstSeen(ctx, call.config, keyring);
    if (
      latest.configHash !== call.hash &&
      seen !== null &&
      seen < configTime(latest) &&
      keyringTarget(await configForRow(ctx, latest), keyring) !==
        keyringTarget(call.config, keyring)
    ) {
      throw new SecretsError(
        "invalid_argument",
        `${describeGroup(where)} was not written: this call's config declares keyring "${keyring}" with a key a later rotation replaced; call again with the current config`,
        fields,
      );
    }
  }
  await recordKeySeen(ctx, call.config, keyring);
}

// ---------------------------------------------------------------------------
// DEK rotation
// ---------------------------------------------------------------------------

type GroupWithSecrets = {
  group: GroupRow;
  secrets: { id: Id<"secrets">; name: string; ciphertext: string }[];
};

/** A group and its secrets' ids, names and ciphertexts, for a rotation. */
export const loadWithSecrets = internalQuery({
  args: groupArgs,
  handler: async (ctx, a): Promise<GroupWithSecrets | null> => {
    const group = await findGroup(ctx, a.tenant, a.group);
    if (group === null) return null;
    const secrets = await ctx.db
      .query("secrets")
      .withIndex("by_group_name", (q) => q.eq("groupId", group._id))
      .take(MAX_SECRETS_PER_GROUP + 1);
    return {
      group,
      secrets: secrets.map((s) => ({
        id: s._id,
        name: s.name,
        ciphertext: s.ciphertext,
      })),
    };
  },
});

/**
 * A new DEK for the group: generated by its keyring's provider (under the
 * key new wraps use), every secret re-encrypted under it, and all swapped
 * in one mutation that bumps `dekVersion`, only if the group's `revision`
 * and wrapped DEK are the ones read. A put or delete meanwhile, or a KEK
 * rotation's re-wrap (so the new DEK is made again under the new key),
 * makes it read the group again, at most `MAX_ATTEMPTS` times, then
 * `invalid_argument`. A KEK rotation of the keyring started during the
 * call, or one under a newer config naming another key, refuses it, not
 * retried (`assertKeyCurrent`): the caller calls again. The re-read on a
 * changed wrapped DEK is then for a move's re-wrap, or a rotation's that
 * started before the call.
 */
export const rotateGroup = action({
  args: { ...configArgs, ...groupArgs },
  returns: v.object({ dekVersion: v.number() }),
  handler: (ctx, a) =>
    boundary(async (): Promise<{ dekVersion: number }> => {
      const calledAt = Date.now();
      assertGroupRef(a);
      const where = a.tenant === undefined ? {} : { tenant: a.tenant };
      for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        const found: GroupWithSecrets | null = await ctx.runQuery(
          internal.rotation.loadWithSecrets,
          {
            ...where,
            group: a.group,
          },
        );
        if (found === null) {
          throw new SecretsError(
            "not_found",
            `${describeGroup(a)} does not exist`,
            groupFields(a),
          );
        }
        const { group: row, secrets } = found;
        if (secrets.length > MAX_SECRETS_PER_GROUP) {
          throw new SecretsError(
            "invalid_argument",
            `${describeGroup(row)} holds more than ${MAX_SECRETS_PER_GROUP} secrets, more than one rotation re-encrypts`,
            groupFields(row),
          );
        }
        const resealed = await withDek(
          await dekInAction(ctx, a.config, row),
          async (old) => {
            const made = await providerFor(row.kek.kind).generate(
              actionContext(ctx, a.config, row.keyring, row.kek.kind, row),
              bindingOf(row),
            );
            return await withDek(made.dek, async (dek) => ({
              wrappedDek: made.wrappedDek,
              kek: made.kek,
              secrets: await Promise.all(
                secrets.map(async (s) => ({
                  id: s.id,
                  ciphertext: await sealValue(
                    dek,
                    refOf(row, s.name),
                    await openSecret(old, row, s),
                  ),
                })),
              ),
            }));
          },
        );
        const dekVersion: number | null = await ctx.runMutation(
          internal.rotation.swap,
          {
            config: a.config,
            hash: a.hash,
            calledAt,
            groupId: row._id,
            revision: row.revision,
            wrappedFrom: row.wrappedDek,
            ...resealed,
          },
        );
        if (dekVersion !== null) return { dekVersion };
      }
      throw new SecretsError(
        "invalid_argument",
        `group changed during rotation: ${describeGroup(a)} changed ${MAX_ATTEMPTS} times while its data key was rotated; try again`,
        groupFields(a),
      );
    }),
});

/**
 * Swaps in a rotated DEK and every re-encrypted secret, bumping
 * `dekVersion` and `revision`, if the group is still at `revision`, still
 * holds the wrapped DEK `wrappedFrom` that was read, and has exactly these
 * secrets; the new `dekVersion`, else null and nothing written. A KEK
 * rotation re-wraps without bumping `revision`: `wrappedFrom` keeps a DEK
 * made under the old key from overwriting a re-wrap by a job that started
 * before the call; a job of the keyring started during the call, or under
 * a newer config naming another key, refuses the swap (`assertKeyCurrent`).
 * At most `MAX_SECRETS_PER_GROUP` + 2 rows.
 */
export const swap = internalMutation({
  args: {
    ...vCallAt,
    groupId: v.id("groups"),
    revision: v.number(),
    wrappedFrom: v.string(),
    wrappedDek: v.string(),
    kek: vKekRef,
    secrets: v.array(v.object({ id: v.id("secrets"), ciphertext: v.string() })),
  },
  returns: v.union(v.number(), v.null()),
  handler: (ctx, a) =>
    boundary(async () => {
      const row = await ctx.db.get(a.groupId);
      if (row === null) return null;
      await assertKeyCurrent(ctx, a, row.keyring, row);
      if (row.revision !== a.revision || row.wrappedDek !== a.wrappedFrom) {
        return null;
      }
      // Exactly the group's secrets now (a put or delete also bumps
      // `revision`; this holds even if a count drifted).
      const current = await ctx.db
        .query("secrets")
        .withIndex("by_group_name", (q) => q.eq("groupId", row._id))
        .take(MAX_SECRETS_PER_GROUP + 1);
      const given = new Set(a.secrets.map((s) => s.id));
      if (
        current.length !== given.size ||
        given.size !== a.secrets.length ||
        current.some((s) => !given.has(s._id))
      ) {
        return null;
      }
      for (const s of a.secrets) {
        await ctx.db.patch(s.id, { ciphertext: s.ciphertext });
      }
      const dekVersion = row.dekVersion + 1;
      await ctx.db.patch(row._id, {
        wrappedDek: a.wrappedDek,
        kek: a.kek,
        dekVersion,
        revision: row.revision + 1,
        updatedAt: Date.now(),
      });
      await recordEvent(ctx, { kind: "dek_rotated", ...groupFieldsOf(row) });
      return dekVersion;
    }),
});

// ---------------------------------------------------------------------------
// Moves
// ---------------------------------------------------------------------------

/**
 * Re-wraps the group's DEK under keyring `to`: unwrapped under its own
 * keyring (with its credentials), wrapped by `to`'s provider under the key
 * `to`'s new wraps use for the group's tenant (with `to`'s credentials). The
 * DEK and values are unchanged, so a released key still opens. Both
 * keyrings must be declared; moving to the keyring it is under is refused.
 * A KEK rotation of `to` started during the call, or one under a newer
 * config naming another key, refuses it, not retried (`assertKeyCurrent`).
 */
export const moveGroup = action({
  args: { ...configArgs, ...groupArgs, to: v.string() },
  returns: v.null(),
  handler: (ctx, a) =>
    boundary(async () => {
      const calledAt = Date.now();
      assertGroupRef(a);
      const target = declaredKeyring(a.config, a.to, a);
      const where = a.tenant === undefined ? {} : { tenant: a.tenant };
      for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        const row = await ctx.runQuery(internal.groups.load, {
          ...where,
          group: a.group,
        });
        if (row === null) {
          throw new SecretsError(
            "not_found",
            `${describeGroup(a)} does not exist`,
            groupFields(a),
          );
        }
        if (row.keyring === a.to) {
          throw new SecretsError(
            "invalid_argument",
            `${describeGroup(row)} is already under keyring "${a.to}"`,
            groupFields(row),
          );
        }
        const moved = await withDek(
          await dekInAction(ctx, a.config, row),
          (dek) =>
            providerFor(target.kek).wrap(
              actionContext(ctx, a.config, a.to, target.kek, row),
              { ...bindingOf(row), keyring: a.to },
              dek,
            ),
        );
        const written = await ctx.runMutation(internal.rotation.moved, {
          config: a.config,
          hash: a.hash,
          calledAt,
          groupId: row._id,
          keyring: row.keyring,
          from: row.wrappedDek,
          to: a.to,
          ...moved,
        });
        if (written) return null;
      }
      throw new SecretsError(
        "invalid_argument",
        `${describeGroup(a)} changed during the move ${MAX_ATTEMPTS} times; try again`,
        groupFields(a),
      );
    }),
});

/**
 * Stores a moved group's keyring and wrapped DEK if it is still under
 * `keyring` with the DEK wrapping that was unwrapped, and no KEK rotation
 * of `to` makes it unsafe (`assertKeyCurrent`);
 * bumps `revision`, so a DEK rotation racing the move reads the group
 * again. `group_moved`.
 */
export const moved = internalMutation({
  args: {
    ...vCallAt,
    groupId: v.id("groups"),
    keyring: v.string(),
    from: v.string(),
    to: v.string(),
    wrappedDek: v.string(),
    kek: vKekRef,
  },
  returns: v.boolean(),
  handler: (ctx, a) =>
    boundary(async () => {
      const row = await ctx.db.get(a.groupId);
      if (row === null) return false;
      await assertKeyCurrent(ctx, a, a.to, row);
      if (row.keyring !== a.keyring || row.wrappedDek !== a.from) {
        return false;
      }
      await ctx.db.patch(row._id, {
        keyring: a.to,
        wrappedDek: a.wrappedDek,
        kek: a.kek,
        revision: row.revision + 1,
        updatedAt: Date.now(),
      });
      await recordEvent(ctx, {
        kind: "group_moved",
        ...groupFieldsOf({ ...row, keyring: a.to }),
      });
      return true;
    }),
});
