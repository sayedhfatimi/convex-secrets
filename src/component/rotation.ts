import { v } from "convex/values";
import { sealValue } from "../crypto/envelope.js";
import { providerFor } from "../providers/registry.js";
import { fromConvexError } from "../shared/convexErrors.js";
import { SecretsError } from "../shared/errors.js";
import { assertKeyringName } from "../shared/names.js";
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
import type { Id } from "./_generated/dataModel.js";
import {
  type ActionCtx,
  action,
  internalAction,
  internalMutation,
  internalQuery,
  mutation,
  query,
} from "./_generated/server.js";
import { configForRow, recordConfig } from "./config.js";
import { recordEvent } from "./events.js";
import {
  actionContext,
  assertGroupRef,
  bindingOf,
  boundary,
  configArgs,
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
 * is simply called again. Every write checks the group is as it was read.
 */

/** How many times a step re-reads a group that changed under it. */
const MAX_ATTEMPTS = 3;

/** A failure as a job row keeps it: its code and message (identifiers only). */
function reasonOf(e: unknown): string {
  const err = fromConvexError(e);
  return err instanceof SecretsError
    ? `${err.code}: ${err.message}`
    : "unexpected error";
}

/** `invalid_argument` unless `keyring` is declared in `config`. */
function assertDeclared(
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
  where: { tenant?: string; group?: string } = {},
) {
  assertKeyringName(keyring);
  if (!Object.hasOwn(config.keyrings, keyring)) {
    throw new SecretsError(
      "invalid_argument",
      `keyring "${keyring}" is not declared`,
      {
        keyring,
        ...(where.tenant === undefined ? {} : { tenant: where.tenant }),
        ...(where.group === undefined ? {} : { group: where.group }),
      },
    );
  }
  return config.keyrings[keyring] as SecretsConfig["keyrings"][string];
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
      assertDeclared(a.config, a.keyring);
      await recordConfig(ctx, a.config, a.hash);
      const open = await ctx.db
        .query("jobs")
        .withIndex("by_keyring_finished", (q) =>
          q.eq("keyring", a.keyring).eq("finished", false),
        )
        .first();
      let jobId: Id<"jobs">;
      if (open !== null) {
        jobId = open._id;
        await ctx.db.patch(jobId, { configHash: a.hash, error: undefined });
      } else {
        jobId = await ctx.db.insert("jobs", {
          kind: "rotateKek",
          keyring: a.keyring,
          configHash: a.hash,
          done: 0,
          unavailable: [],
          unavailableCount: 0,
          finished: false,
          startedAt: Date.now(),
        });
      }
      await ctx.scheduler.runAfter(0, internal.rotation.page, { jobId });
      return { jobId };
    }),
});

/** The job's keyring, cursor and config, for a page; null when gone or finished. */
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
 * One page of a job: each group re-wrapped (or found already on target),
 * a group's own failure listed in the job, never skipped silently. A
 * failure of the page as a whole (the config, KMS unavailable, anything not
 * about one group) writes the job's `error` and leaves it unfinished, to be
 * resumed by `rotateKek`. Its args are the job id only.
 */
export const page = internalAction({
  args: { jobId: v.id("jobs") },
  returns: v.null(),
  handler: async (ctx, { jobId }) => {
    let from: string | null | undefined;
    try {
      const start = await ctx.runQuery(internal.rotation.pageStart, { jobId });
      if (start === null) return null;
      from = start.cursor;
      const groups = await ctx.runQuery(internal.rotation.groupsPage, {
        keyring: start.keyring,
        cursor: start.cursor,
        numItems: ROTATION_PAGE,
      });
      let done = 0;
      const failed: UnavailableGroup[] = [];
      for (const row of groups.page) {
        try {
          const result = await rekeyGroup(
            ctx,
            start.config,
            start.keyring,
            row,
          );
          if (result !== "gone") done++;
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
        }
      }
      await ctx.runMutation(internal.rotation.advance, {
        jobId,
        from: start.cursor,
        cursor: groups.continueCursor,
        isDone: groups.isDone,
        done,
        failed,
      });
    } catch (e) {
      await ctx.runMutation(internal.rotation.fail, {
        jobId,
        ...(from === undefined ? {} : { from }),
        error: reasonOf(e),
      });
    }
    return null;
  },
});

/**
 * Re-wraps one group under its keyring's current key, its DEK unchanged:
 * `skipped` when already there, `gone` when the group was deleted or moved
 * away meanwhile. The write checks the wrapped DEK is the one re-wrapped,
 * else the group is read again, at most `MAX_ATTEMPTS` times.
 */
async function rekeyGroup(
  ctx: ActionCtx,
  config: SecretsConfig,
  keyring: string,
  first: GroupRow,
): Promise<"rotated" | "skipped" | "gone"> {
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
      groupId: row._id,
      keyring,
      from: row.wrappedDek,
      wrappedDek: next.wrappedDek,
      kek: next.kek,
    });
    if (written) return "rotated";
  }
  throw new SecretsError(
    "invalid_argument",
    `${describeGroup(first)} changed during rotation ${MAX_ATTEMPTS} times`,
    groupFields(first),
  );
}

/** Stores a re-wrapped DEK if the group still holds the one re-wrapped; `kek_rotated`. */
export const rewrapped = internalMutation({
  args: {
    groupId: v.id("groups"),
    keyring: v.string(),
    from: v.string(),
    wrappedDek: v.string(),
    kek: vKekRef,
  },
  returns: v.boolean(),
  handler: async (ctx, a) => {
    const row = await ctx.db.get(a.groupId);
    if (
      row === null ||
      row.keyring !== a.keyring ||
      row.wrappedDek !== a.from
    ) {
      return false;
    }
    await ctx.db.patch(row._id, {
      wrappedDek: a.wrappedDek,
      kek: a.kek,
      updatedAt: Date.now(),
    });
    await recordEvent(ctx, { kind: "kek_rotated", ...groupFieldsOf(row) });
    return true;
  },
});

/**
 * Records a page and schedules the next, or finishes the job; only if the
 * job is still at the cursor the page started from (else another page got
 * there first, and this one's work is dropped: false).
 */
export const advance = internalMutation({
  args: {
    jobId: v.id("jobs"),
    from: v.union(v.string(), v.null()),
    cursor: v.string(),
    isDone: v.boolean(),
    done: v.number(),
    failed: v.array(vUnavailableGroup),
  },
  returns: v.boolean(),
  handler: async (ctx, a) => {
    const job = await ctx.db.get(a.jobId);
    if (job === null || job.finished || (job.cursor ?? null) !== a.from) {
      return false;
    }
    const now = Date.now();
    await ctx.db.patch(a.jobId, {
      cursor: a.cursor,
      done: job.done + a.done,
      unavailable: [...job.unavailable, ...a.failed].slice(
        0,
        MAX_UNAVAILABLE_LISTED,
      ),
      unavailableCount: job.unavailableCount + a.failed.length,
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
 * Writes a failed page's error to the job, which stays unfinished; not when
 * the job has moved past the page's cursor meanwhile (`from`, when known).
 */
export const fail = internalMutation({
  args: {
    jobId: v.id("jobs"),
    from: v.optional(v.union(v.string(), v.null())),
    error: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, a) => {
    const job = await ctx.db.get(a.jobId);
    if (job === null || job.finished) return null;
    if (a.from !== undefined && (job.cursor ?? null) !== a.from) return null;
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
 * is the one read. A put or delete meanwhile makes it read the group again,
 * at most `MAX_ATTEMPTS` times, then `invalid_argument`.
 */
export const rotateGroup = action({
  args: { ...configArgs, ...groupArgs },
  returns: v.object({ dekVersion: v.number() }),
  handler: (ctx, a) =>
    boundary(async (): Promise<{ dekVersion: number }> => {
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
            groupId: row._id,
            revision: row.revision,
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
 * `dekVersion` and `revision`, if the group is still at `revision` with
 * exactly these secrets; the new `dekVersion`, else null and nothing
 * written. At most `MAX_SECRETS_PER_GROUP` + 2 rows.
 */
export const swap = internalMutation({
  args: {
    groupId: v.id("groups"),
    revision: v.number(),
    wrappedDek: v.string(),
    kek: vKekRef,
    secrets: v.array(v.object({ id: v.id("secrets"), ciphertext: v.string() })),
  },
  returns: v.union(v.number(), v.null()),
  handler: async (ctx, a) => {
    const row = await ctx.db.get(a.groupId);
    if (row === null || row.revision !== a.revision) return null;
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
  },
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
 */
export const moveGroup = action({
  args: { ...configArgs, ...groupArgs, to: v.string() },
  returns: v.null(),
  handler: (ctx, a) =>
    boundary(async () => {
      assertGroupRef(a);
      const target = assertDeclared(a.config, a.to, a);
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
 * `keyring` with the DEK wrapping that was unwrapped; bumps `revision`, so
 * a DEK rotation racing the move reads the group again. `group_moved`.
 */
export const moved = internalMutation({
  args: {
    groupId: v.id("groups"),
    keyring: v.string(),
    from: v.string(),
    to: v.string(),
    wrappedDek: v.string(),
    kek: vKekRef,
  },
  returns: v.boolean(),
  handler: async (ctx, a) => {
    const row = await ctx.db.get(a.groupId);
    if (
      row === null ||
      row.keyring !== a.keyring ||
      row.wrappedDek !== a.from
    ) {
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
  },
});
