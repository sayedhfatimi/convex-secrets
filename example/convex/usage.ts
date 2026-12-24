import type { Auth } from "convex/server";
import { ConvexError, v } from "convex/values";
import type {
  CheckReport,
  GroupName,
  SecretsEvent,
} from "../../src/client/index.js";
import { internal } from "./_generated/api";
import {
  action,
  internalAction,
  internalQuery,
  mutation,
  query,
} from "./_generated/server";
import { secretsFor } from "./secrets";

/**
 * Samples an app copies. Each user's API keys are one group, named from
 * the signed-in user (`ctx.auth`), never from an argument, so a caller can
 * reach only their own. No public function returns a value: keys are
 * stored, listed by name and hint, and used here, on the server.
 */

/** The group holding a user's keys. */
const groupOf = (userId: string): GroupName => `user:${userId}`;

/**
 * The signed-in user's group. `subject` is the user's id at the app's one
 * identity provider (an app with several would use `tokenIdentifier`).
 */
async function myGroup(ctx: { auth: Auth }): Promise<GroupName> {
  const identity = await ctx.auth.getUserIdentity();
  if (identity === null) throw new ConvexError("not signed in");
  return groupOf(identity.subject);
}

/** Stands in for the upstream API the user's key is for. */
const SERVICE_URL = "https://api.example.com/v1/me";

/**
 * Saves the user's key for `service`, replacing any earlier one. The first
 * key creates the user's group under the `users` keyring (a new data key,
 * which is why this is an action). The hint keeps the last 4 characters,
 * for the user's settings page.
 */
export const saveApiKey = action({
  args: { service: v.string(), apiKey: v.string() },
  returns: v.null(),
  handler: async (ctx, { service, apiKey }): Promise<null> => {
    const group = await myGroup(ctx);
    await secretsFor().put(ctx, {
      group,
      name: service,
      value: apiKey,
      hint: "last4",
      keyring: "users",
    });
    return null;
  },
});

/** The user's keys: service names and hints, never values. */
export const listApiKeys = query({
  args: {},
  returns: v.array(
    v.object({
      service: v.string(),
      hint: v.optional(v.string()),
      updatedAt: v.number(),
    }),
  ),
  handler: async (ctx) => {
    const group = await myGroup(ctx);
    const keys = await secretsFor().list(ctx, { group });
    return keys.map((k) => ({
      service: k.name,
      ...(k.hint === undefined ? {} : { hint: k.hint }),
      updatedAt: k.updatedAt,
    }));
  },
});

/**
 * Uses the user's key for `service` on the server: the value is read here,
 * sent upstream, and only whether the call worked comes back. A KMS
 * keyring's value can be read only in an action.
 */
export const useApiKey = action({
  args: { service: v.string() },
  returns: v.object({ ok: v.boolean() }),
  handler: async (ctx, { service }): Promise<{ ok: boolean }> => {
    const group = await myGroup(ctx);
    const apiKey = await secretsFor().getOrThrow(ctx, { group, name: service });
    const res = await fetch(SERVICE_URL, {
      headers: { authorization: `Bearer ${apiKey}` },
    });
    return { ok: res.ok };
  },
});

/** Deletes the user's key for `service`; false when there was none. */
export const deleteApiKey = mutation({
  args: { service: v.string() },
  returns: v.boolean(),
  handler: async (ctx, { service }): Promise<boolean> => {
    const group = await myGroup(ctx);
    return await secretsFor().delete(ctx, { group, name: service });
  },
});

/**
 * Starts the user's job on the app's worker: the user is taken from
 * `ctx.auth` here, and `dispatchToWorker` (internal) does the release.
 */
export const startWorker = mutation({
  args: {},
  returns: v.null(),
  handler: async (ctx): Promise<null> => {
    const identity = await ctx.auth.getUserIdentity();
    if (identity === null) throw new ConvexError("not signed in");
    await ctx.scheduler.runAfter(0, internal.usage.dispatchToWorker, {
      userId: identity.subject,
    });
    return null;
  },
});

/**
 * Releases a user's data key to the app's worker, with the group's
 * ciphertexts, and the worker opens them with
 * `@sayedhfatimi/convex-secrets/envelope`'s `openSealed`. Internal only: a
 * released key leaves the component's protection, so it goes only to the
 * worker, over an authenticated channel (HTTPS and the worker's own token),
 * never to a browser. Each release is recorded with its purpose.
 */
export const dispatchToWorker = internalAction({
  args: { userId: v.string() },
  returns: v.null(),
  handler: async (ctx, { userId }): Promise<null> => {
    const url = process.env.EXAMPLE_WORKER_URL;
    const token = process.env.EXAMPLE_WORKER_TOKEN;
    if (!url || !token) {
      throw new Error(
        "set EXAMPLE_WORKER_URL and EXAMPLE_WORKER_TOKEN to send keys to a worker",
      );
    }
    const secrets = secretsFor();
    const group = groupOf(userId);
    const sealed = await secrets.sealed(ctx, { group });
    if (sealed === null) return null; // the user has no keys
    const key = await secrets.releaseKey(ctx, { group, purpose: "worker" });
    const res = await fetch(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ key, sealed }),
    });
    if (!res.ok) throw new Error(`the worker refused the job: ${res.status}`);
    return null;
  },
});

/**
 * Whether each keyring is ready: for `app` the KEK versions present, for
 * `users` the AWS key, the KMS key and a round trip. Run it from the
 * dashboard or `npx convex run usage:checkKeyrings` after changing keys.
 */
export const checkKeyrings = internalAction({
  args: {},
  handler: async (ctx): Promise<CheckReport> => {
    return await secretsFor().check(ctx);
  },
});

/** The newest events (changes, releases, checks; never values), for an admin page. */
export const recentEvents = internalQuery({
  args: {},
  handler: async (ctx): Promise<SecretsEvent[]> => {
    const { page } = await secretsFor().events(ctx, { limit: 20 });
    return page;
  },
});
