// `recordConfig`, `configByHash` and `configForRow` follow convex-fleet
// 0.6.0 (src/component/config.ts), same author, Apache-2.0.
import { normalEndpoint, testEndpointProblem } from "../shared/endpoints.js";
import { SecretsError, type SecretsErrorFields } from "../shared/errors.js";
import { keyringTarget } from "../shared/names.js";
import type { SecretsConfig } from "../shared/types.js";
import type { Doc } from "./_generated/dataModel.js";
import type { MutationCtx, QueryCtx } from "./_generated/server.js";

/**
 * Records the config the app passed, keyed by its hash (the client's
 * SHA-256 of the canonical JSON, handle kinds included). It writes only
 * when the hash is new, so two configs in use on one deployment never
 * contend on these rows; a known hash costs one indexed read. Run by the
 * mutations that insert a group or a job.
 */
export async function recordConfig(
  ctx: MutationCtx,
  config: SecretsConfig,
  hash: string,
): Promise<void> {
  const known = await ctx.db
    .query("configs")
    .withIndex("by_hash", (q) => q.eq("hash", hash))
    .first();
  if (known) return;
  await ctx.db.insert("configs", { hash, config });
}

/**
 * When the deployment first saw `keyring` declared with the key `config`
 * gives it (`keyringTarget`), or null if never (or not declared). One
 * indexed read.
 */
export async function keyFirstSeen(
  ctx: Pick<QueryCtx, "db">,
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
): Promise<number | null> {
  const target = keyringTarget(config, keyring);
  if (target === null) return null;
  const row = await ctx.db
    .query("keySeen")
    .withIndex("by_keyring_target", (q) =>
      q.eq("keyring", keyring).eq("target", target),
    )
    .first();
  return row?.at ?? null;
}

/**
 * Records that `keyring`'s key, as `config` declares it, is seen now,
 * unless it was seen before: at most one row a keyring and key, written
 * only the first time. Run where a key is used, once the call passed the
 * staleness check: a group's creation and a rotation's or move's write
 * (`assertKeyCurrent`, before the write compares the group), and a
 * `rotateKek` (`keyReplaced`).
 */
export async function recordKeySeen(
  ctx: MutationCtx,
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
): Promise<void> {
  const target = keyringTarget(config, keyring);
  if (target === null) return;
  if ((await keyFirstSeen(ctx, config, keyring)) !== null) return;
  await ctx.db.insert("keySeen", { keyring, target, at: Date.now() });
}

// ---------------------------------------------------------------------------
// A call's key against a KEK rotation
// ---------------------------------------------------------------------------

/** When a job took its current config: its start, or its last resume. */
export const configTime = (job: Doc<"jobs">): number =>
  job.configAt ?? job.startedAt;

/**
 * The keyring's latest `rotateKek` job: its unfinished one or its newest
 * finished one, whichever took its config later; null if it has none.
 */
export async function latestJob(
  ctx: Pick<QueryCtx, "db">,
  keyring: string,
): Promise<Doc<"jobs"> | null> {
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
  return open === null || (done !== null && configTime(done) > configTime(open))
    ? done
    : open;
}

/**
 * Whether the call's config declares `keyring` with a key `job` replaced:
 * another key than the job's config (`keyringTarget`: kind and KMS
 * `keyId`; env declarations never differ), one the deployment had seen
 * before the job took its config (`keySeen`). That is a stale deploy,
 * whatever else its config says. A key never seen before is a newer
 * config, not a stale one.
 */
export async function keyReplaced(
  ctx: Pick<QueryCtx, "db">,
  call: { config: SecretsConfig; hash: string },
  keyring: string,
  job: Doc<"jobs">,
): Promise<boolean> {
  if (job.configHash === call.hash) return false;
  const seen = await keyFirstSeen(ctx, call.config, keyring);
  return (
    seen !== null &&
    seen < configTime(job) &&
    keyringTarget(await configForRow(ctx, job), keyring) !==
      keyringTarget(call.config, keyring)
  );
}

/**
 * `invalid_argument` (nothing written) when the call writing a group's DEK
 * under `keyring` may undo a KEK rotation: a rotation's or move's write
 * (`swap`, `moved`) or a group's creation (`insert`). Read against the
 * keyring's latest job (`latestJob`), it refuses when either holds:
 *
 * - **The job started, or resumed, once the call had begun** (`calledAt`),
 *   under any config, of any kind: it may have re-wrapped the group, or
 *   passed it, or finished, while the call held a DEK wrapped under the
 *   key it was replacing (a running action isn't sure to see a changed
 *   `SECRETS_KEKS`, and a tenant's own KMS key isn't in the config to
 *   compare).
 * - **The call's key is one the job replaced** (`keyReplaced`).
 *
 * A call that passes both checks records its key as seen, before the write
 * compares the group (so also when that compare then finds the group
 * changed); a refused one writes nothing. `refused` words the refusal: what was not done, and the
 * error's fields. Not retried by the caller's action (reading the group
 * again can't help): its caller calls again.
 */
export async function assertKeyCurrent(
  ctx: MutationCtx,
  call: { config: SecretsConfig; hash: string; calledAt: number },
  keyring: string,
  refused: { subject: string; fields: SecretsErrorFields },
): Promise<void> {
  const latest = await latestJob(ctx, keyring);
  if (latest !== null) {
    if (configTime(latest) >= call.calledAt) {
      throw new SecretsError(
        "invalid_argument",
        `${refused.subject}: the key of keyring "${keyring}" was rotated during this call; call again`,
        refused.fields,
      );
    }
    if (await keyReplaced(ctx, call, keyring, latest)) {
      throw new SecretsError(
        "invalid_argument",
        `${refused.subject}: this call's config declares keyring "${keyring}" with a key a later rotation replaced; call again with the current config`,
        refused.fields,
      );
    }
  }
  await recordKeySeen(ctx, call.config, keyring);
}

/** A recorded config by its hash; `not_found` if it was never recorded. */
export async function configByHash(
  ctx: Pick<QueryCtx, "db">,
  hash: string,
): Promise<SecretsConfig> {
  const found = await ctx.db
    .query("configs")
    .withIndex("by_hash", (q) => q.eq("hash", hash))
    .first();
  if (!found) {
    throw new SecretsError(
      "not_found",
      `no config is recorded with hash ${hash}: the job or row that names it was made by a call whose config was never recorded`,
    );
  }
  return found.config;
}

/** The config a row (a rotation job) was made under, by its `configHash`. */
export function configForRow(
  ctx: Pick<QueryCtx, "db">,
  row: { configHash: string },
): Promise<SecretsConfig> {
  return configByHash(ctx, row.configHash);
}

/**
 * The endpoint replacing the provider's host for `keyring`, checked again
 * here (the client checked it at construction, but a recorded config is
 * read as stored): only `http://` to a private IP literal or a single-label
 * host, and only for a keyring that has a credentials handle, since an
 * endpoint is where those credentials go. The URL returned is the one as
 * parsed for the check, so what was checked is what is fetched. Throws
 * `invalid_argument`; `undefined` when the config names none.
 */
export function testEndpointFor(
  config: Pick<SecretsConfig, "keyrings" | "testEndpoints">,
  keyring: string,
): string | undefined {
  const endpoints = config.testEndpoints;
  if (endpoints === undefined || !Object.hasOwn(endpoints, keyring)) {
    return undefined;
  }
  const url = endpoints[keyring] as string;
  const decl = Object.hasOwn(config.keyrings, keyring)
    ? config.keyrings[keyring]
    : undefined;
  if (decl === undefined || !("credentials" in decl)) {
    throw new SecretsError(
      "invalid_argument",
      `testEndpoints names keyring "${keyring}", which has no credentials handle for an endpoint to serve`,
      { keyring },
    );
  }
  const problem = testEndpointProblem(url);
  if (problem !== null) {
    throw new SecretsError(
      "invalid_argument",
      `testEndpoints.${keyring} ${problem}`,
      { keyring },
    );
  }
  return normalEndpoint(url);
}
