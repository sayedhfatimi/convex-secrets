// Follows convex-fleet 0.6.0 (src/component/credentials.ts), same author,
// Apache-2.0: the callback's own error never escapes.
//
// This module names the `keyArn` field of the credentials callback's
// contract (its argument and its answer); no other component module does.
import type { FunctionHandle } from "convex/server";
import type { ProviderContext } from "../providers/types.js";
import { SecretsError, type SecretsErrorFields } from "../shared/errors.js";
import { parseKeyArn } from "../shared/names.js";
import type {
  Credentials,
  HandleRef,
  Purpose,
  SecretsConfig,
} from "../shared/types.js";
import type { ActionCtx } from "./_generated/server.js";
import { testEndpointFor } from "./config.js";

/** The only error text a throwing credentials callback leaves behind. */
export const CREDENTIALS_FAILED = "credentials callback failed";
/** The error text of a callback that answered `null`. */
export const CREDENTIALS_NULL = "credentials callback returned null";

/**
 * The purposes that choose a target key, for which a `keyArn` in the
 * callback's answer (a tenant's own key) is honoured. Never `unwrap`, which
 * pins the ARN stored with the group, nor anything else.
 */
const TARGET_PURPOSES: ReadonlySet<Purpose> = new Set<Purpose>([
  "generate",
  "wrap",
  "rewrap",
]);

type HandleCtx = Pick<ActionCtx, "runQuery" | "runAction">;

/**
 * Calls the app's handle the way the app declared it: a query with
 * `runQuery`, an action with `runAction`. Private: the credentials handle
 * is reached only through `credentialsFor` (`credentials.test.ts` holds
 * every other module to that).
 */
async function callHandle(
  ctx: HandleCtx,
  ref: HandleRef,
  args: Record<string, unknown>,
): Promise<unknown> {
  if (ref.kind === "action") {
    return await ctx.runAction(ref.handle as FunctionHandle<"action">, args);
  }
  return await ctx.runQuery(ref.handle as FunctionHandle<"query">, args);
}

const isText = (x: unknown): x is string => typeof x === "string" && x !== "";

/**
 * The app's credentials for one provider call on `keyring`, asked about the
 * KMS key `keyArn` with `purpose` (and `tenant`, when the group has one).
 * Used for that call and never stored or logged.
 *
 * - Whatever the handle throws is dropped (its message may carry a
 *   secret): `credentials_failed` with `CREDENTIALS_FAILED` is all that
 *   escapes. `null` is `credentials_failed` with `CREDENTIALS_NULL`, and an
 *   answer without a non-empty access key id and secret (or with an empty
 *   session token or key ARN) is `credentials_failed` too.
 * - A `keyArn` in the answer must be a key ARN (`parseKeyArn`: an alias can
 *   be repointed): else `invalid_argument` naming the keyring, never the
 *   ARN. It is kept for `generate`, `wrap` and `rewrap` only, and removed
 *   for every other purpose, so a provider can't unwrap with it.
 */
export async function credentialsFor(
  ctx: HandleCtx,
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
  purpose: Purpose,
  keyArn: string,
  tenant?: string,
): Promise<Credentials> {
  const fields: SecretsErrorFields = { keyring };
  if (tenant !== undefined) fields.tenant = tenant;
  const decl = Object.hasOwn(config.keyrings, keyring)
    ? config.keyrings[keyring]
    : undefined;
  if (decl === undefined) {
    throw new SecretsError(
      "invalid_argument",
      `keyring "${keyring}" is not declared`,
      fields,
    );
  }
  const ref = "credentials" in decl ? decl.credentials : undefined;
  if (ref === undefined) {
    throw new SecretsError(
      "credentials_failed",
      `keyring "${keyring}" has no credentials callback`,
      fields,
    );
  }

  let answer: unknown;
  try {
    answer = await callHandle(ctx, ref, {
      keyring,
      purpose,
      keyArn,
      ...(tenant === undefined ? {} : { tenant }),
    });
  } catch {
    throw new SecretsError("credentials_failed", CREDENTIALS_FAILED, fields);
  }
  if (answer === null) {
    throw new SecretsError("credentials_failed", CREDENTIALS_NULL, fields);
  }
  const c = (typeof answer === "object" ? answer : {}) as Record<
    string,
    unknown
  >;
  if (
    !isText(c.accessKeyId) ||
    !isText(c.secretAccessKey) ||
    (c.sessionToken !== undefined && !isText(c.sessionToken)) ||
    (c.keyArn !== undefined && !isText(c.keyArn))
  ) {
    throw new SecretsError(
      "credentials_failed",
      `the credentials callback of keyring "${keyring}" returned no usable AWS access key id and secret`,
      fields,
    );
  }
  if (c.keyArn !== undefined) {
    try {
      parseKeyArn(c.keyArn);
    } catch (e) {
      // `parseKeyArn` names the expected shape, never the value.
      const why = e instanceof SecretsError ? `: ${e.message}` : "";
      throw new SecretsError(
        "invalid_argument",
        `keyring "${keyring}": the credentials callback returned a keyArn that is not a KMS key ARN${why}`,
        fields,
      );
    }
  }
  // Only the known fields, so nothing else the callback returned travels on.
  const out: Credentials = {
    accessKeyId: c.accessKeyId,
    secretAccessKey: c.secretAccessKey,
  };
  if (c.sessionToken !== undefined) out.sessionToken = c.sessionToken;
  if (c.keyArn !== undefined && TARGET_PURPOSES.has(purpose)) {
    out.keyArn = c.keyArn;
  }
  return out;
}

/**
 * What a provider call on `keyring` gets from the config: the credentials
 * closure (`ProviderContext.credentials`, asking `credentialsFor`) and the
 * checked test endpoint, if any. The endpoint is checked here, before the
 * closure can ask the handle, so a real credential can't go to a public
 * host: `invalid_argument`.
 */
export function providerAccess(
  ctx: HandleCtx,
  config: Pick<SecretsConfig, "keyrings" | "testEndpoints">,
  keyring: string,
): Pick<ProviderContext, "credentials" | "endpoint"> {
  const endpoint = testEndpointFor(config, keyring);
  return {
    credentials: (purpose, key, tenant) =>
      credentialsFor(ctx, config, keyring, purpose, key, tenant),
    ...(endpoint === undefined ? {} : { endpoint }),
  };
}
