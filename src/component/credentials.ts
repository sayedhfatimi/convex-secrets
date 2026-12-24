// Follows convex-fleet 0.6.0 (src/component/credentials.ts), same author,
// Apache-2.0: the callback's own error never escapes.
import type { FunctionHandle } from "convex/server";
import type { ProviderContext } from "../providers/types.js";
import { SecretsError, type SecretsErrorFields } from "../shared/errors.js";
import { readCredentials } from "../shared/names.js";
import type {
  Credentials,
  HandleRef,
  Purpose,
  SecretsConfig,
} from "../shared/types.js";
import { credentialsCallArgs } from "../shared/validators.js";
import type { ActionCtx } from "./_generated/server.js";
import { testEndpointFor } from "./config.js";

/** The only error text a throwing credentials callback leaves behind. */
export const CREDENTIALS_FAILED = "credentials callback failed";
/** The error text of a callback that answered `null`. */
export const CREDENTIALS_NULL = "credentials callback returned null";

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

/**
 * The app's credentials for one provider call on `keyring`, asked about the
 * KMS key `key` with `purpose` (and `tenant`, when the group has one). Used
 * for that call and never stored or logged.
 *
 * Whatever the handle throws is dropped (its message may carry a secret):
 * `credentials_failed` with `CREDENTIALS_FAILED` is all that escapes. `null`
 * is `credentials_failed` with `CREDENTIALS_NULL`. Any other answer is
 * checked by `readCredentials` (shape, and the tenant key it may name,
 * honoured only for the purposes choosing a target key).
 */
export async function credentialsFor(
  ctx: HandleCtx,
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
  purpose: Purpose,
  key: string,
  tenant?: string,
): Promise<Credentials> {
  const fields: SecretsErrorFields & { keyring: string } = { keyring };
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
    answer = await callHandle(
      ctx,
      ref,
      credentialsCallArgs(keyring, purpose, key, tenant),
    );
  } catch {
    throw new SecretsError("credentials_failed", CREDENTIALS_FAILED, fields);
  }
  if (answer === null) {
    throw new SecretsError("credentials_failed", CREDENTIALS_NULL, fields);
  }
  return readCredentials(answer, purpose, fields);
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
