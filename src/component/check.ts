import { v } from "convex/values";
import { detailOf } from "../providers/check.js";
import { providerFor } from "../providers/registry.js";
import { CHECK_GROUP, type KekProvider } from "../providers/types.js";
import { fromConvexError } from "../shared/convexErrors.js";
import type {
  CheckReport,
  CheckStep,
  KekRef,
  KeyringConfig,
  SecretsConfig,
} from "../shared/types.js";
import { vCheckReport, vKekRef } from "../shared/validators.js";
import { internal } from "./_generated/api.js";
import {
  type ActionCtx,
  action,
  internalMutation,
  internalQuery,
} from "./_generated/server.js";
import { recordEvent } from "./events.js";
import {
  actionContext,
  boundary,
  configArgs,
  declaredKeyring,
} from "./groups.js";

/**
 * The readiness check: each keyring's provider runs its round trip for the
 * probe group (nothing stored), the component counts the groups needing a
 * key the check found missing (when the provider can say which), and one
 * `check` event a keyring is recorded. Nothing else is written.
 */

/** The most groups one page of the missing-key count reads. */
export const CHECK_PAGE = 500;

type Report = CheckReport[number];

/**
 * A readiness round trip for each keyring the config declares, or only the
 * one named (`invalid_argument` when it isn't declared). One keyring's
 * failure, thrown or reported, never stops the others.
 */
export const check = action({
  args: { ...configArgs, keyring: v.optional(v.string()) },
  returns: vCheckReport,
  handler: (ctx, a) =>
    boundary(async () => {
      if (a.keyring !== undefined) declaredKeyring(a.config, a.keyring);
      const names =
        a.keyring === undefined ? Object.keys(a.config.keyrings) : [a.keyring];
      const reports: CheckReport = [];
      for (const keyring of names) {
        reports.push(await checkKeyring(ctx, a.config, keyring));
        await ctx.runMutation(internal.check.recorded, { keyring });
      }
      return reports;
    }),
});

/**
 * One keyring's report. Anything thrown is contained: by the provider's
 * check (or before it), as a failed `check` step; while counting, as a
 * failed `groups` step after the provider's own steps.
 */
async function checkKeyring(
  ctx: ActionCtx,
  config: SecretsConfig,
  keyring: string,
): Promise<Report> {
  // Read before anything can throw, so a failed report still names it.
  const kind = (config.keyrings[keyring] as KeyringConfig).kek;
  const failedStep = (step: string, e: unknown): CheckStep => ({
    step,
    ok: false,
    detail: detailOf(fromConvexError(e), []),
  });
  let provider: KekProvider;
  let report: Report;
  try {
    declaredKeyring(config, keyring);
    provider = providerFor(kind);
    report = await provider.check(
      actionContext(ctx, config, keyring, kind, { group: CHECK_GROUP }),
    );
  } catch (e) {
    return { keyring, kind, ok: false, steps: [failedStep("check", e)] };
  }
  let count: number | null;
  try {
    count = await countMissing(ctx, keyring, provider, report);
  } catch (e) {
    return {
      ...report,
      ok: false,
      steps: [...report.steps, failedStep("groups", e)],
    };
  }
  if (count === null) return report;
  return {
    ...report,
    ok: report.ok && count === 0,
    groupsNeedingMissingVersions: count,
    steps: [
      ...report.steps,
      {
        step: "groups",
        ok: count === 0,
        detail:
          count === 0
            ? "no group needs a missing key"
            : `${count} ${count === 1 ? "group needs" : "groups need"} a key that is missing`,
      },
    ],
  };
}

/**
 * How many of `keyring`'s groups need a key `report` found missing, page
 * by page; null when the provider counts nothing (no `missing`, or it
 * found no key missing).
 */
async function countMissing(
  ctx: ActionCtx,
  keyring: string,
  provider: KekProvider,
  report: Report,
): Promise<number | null> {
  const needs = provider.missing?.(report) ?? null;
  if (needs === null) return null;
  let count = 0;
  let cursor: string | null = null;
  for (;;) {
    const page: { keks: KekRef[]; continueCursor: string; isDone: boolean } =
      await ctx.runQuery(internal.check.keksPage, { keyring, cursor });
    for (const kek of page.keks) if (needs(kek)) count++;
    if (page.isDone) return count;
    cursor = page.continueCursor;
  }
}

/** What wrapped each of at most `CHECK_PAGE` groups of `keyring`, from `cursor`. */
export const keksPage = internalQuery({
  args: { keyring: v.string(), cursor: v.union(v.string(), v.null()) },
  returns: v.object({
    keks: v.array(vKekRef),
    continueCursor: v.string(),
    isDone: v.boolean(),
  }),
  handler: async (ctx, a) => {
    const page = await ctx.db
      .query("groups")
      .withIndex("by_keyring", (q) => q.eq("keyring", a.keyring))
      .paginate({ cursor: a.cursor, numItems: CHECK_PAGE });
    return {
      keks: page.page.map((row) => row.kek),
      continueCursor: page.continueCursor,
      isDone: page.isDone,
    };
  },
});

/** Records a keyring's `check` event. */
export const recorded = internalMutation({
  args: { keyring: v.string() },
  returns: v.null(),
  handler: async (ctx, a) => {
    await recordEvent(ctx, { kind: "check", keyring: a.keyring });
    return null;
  },
});
