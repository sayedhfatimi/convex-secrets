// `recordConfig`, `configByHash` and `configForRow` follow convex-fleet
// 0.6.0 (src/component/config.ts), same author, Apache-2.0.
import { normalEndpoint, testEndpointProblem } from "../shared/endpoints.js";
import { SecretsError } from "../shared/errors.js";
import { keyringTarget } from "../shared/names.js";
import type { SecretsConfig } from "../shared/types.js";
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
 * only the first time. Run where a key is used: a group's creation, a
 * `rotateKek`, and a rotation's or move's write once it passes the
 * staleness check (`assertKeyCurrent`), before it compares the group.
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
