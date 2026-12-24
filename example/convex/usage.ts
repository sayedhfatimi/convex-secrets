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
  internalMutation,
  internalQuery,
  mutation,
  query,
} from "./_generated/server";
import { secretsFor } from "./secrets";

/**
 * Samples an app copies. Each user's API keys are one group, named from
 * the signed-in user (`ctx.auth`), never from an argument, so a caller can
 * reach only their own. No public function returns a value: keys are
 * stored, listed by name and hint, and used here, on the server. Internal
 * functions take a `userId` only from the app's own code, which has already
 * decided who may do what.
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

/**
 * The upstream APIs users can save a key for, and the one URL each key is
 * sent to. A key is stored under its service's name and only ever sent to
 * that service's URL, so one service's key can't reach another's upstream.
 */
const SERVICES = {
  openai: "https://api.openai.com/v1/models",
  github: "https://api.github.com/user",
} as const;
const vService = v.union(v.literal("openai"), v.literal("github"));

/**
 * A credential as the app accepts it: trimmed, non-empty printable ASCII,
 * so it can go in a header without breaking it (no line breaks) and never
 * fails there, later, with the value in an error. The error never echoes it.
 */
function credential(value: string, what: string): string {
  const trimmed = value.trim();
  if (!/^[\x20-\x7e]+$/.test(trimmed)) {
    throw new ConvexError(`${what} must be non-empty printable ASCII`);
  }
  return trimmed;
}

/**
 * Saves the user's key for `service`, replacing any earlier one. The first
 * key creates the user's group under the `users` keyring (a new data key,
 * which is why this is an action). The hint keeps the last 4 characters,
 * for the user's settings page.
 */
export const saveApiKey = action({
  args: { service: vService, apiKey: v.string() },
  returns: v.null(),
  handler: async (ctx, { service, apiKey }): Promise<null> => {
    const group = await myGroup(ctx);
    await secretsFor().put(ctx, {
      group,
      name: service,
      value: credential(apiKey, "an API key"),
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
 * sent to that service's URL, and only whether the call worked comes back.
 * A KMS keyring's value can be read only in an action.
 */
export const useApiKey = action({
  args: { service: vService },
  returns: v.object({ ok: v.boolean() }),
  handler: async (ctx, { service }): Promise<{ ok: boolean }> => {
    const group = await myGroup(ctx);
    const apiKey = await secretsFor().getOrThrow(ctx, { group, name: service });
    const res = await fetch(SERVICES[service], {
      headers: { authorization: `Bearer ${apiKey}` },
    });
    return { ok: res.ok };
  },
});

/** Deletes the user's key for `service`; false when there was none. */
export const deleteApiKey = mutation({
  args: { service: vService },
  returns: v.boolean(),
  handler: async (ctx, { service }): Promise<boolean> => {
    const group = await myGroup(ctx);
    return await secretsFor().delete(ctx, { group, name: service });
  },
});

/**
 * A new data key for the user's group, every value re-encrypted under it
 * (e.g. after a release the app no longer trusts). Internal: the app's own
 * code decides when.
 */
export const rotateUserKey = internalAction({
  args: { userId: v.string() },
  returns: v.object({ dekVersion: v.number() }),
  handler: async (ctx, { userId }): Promise<{ dekVersion: number }> => {
    return await secretsFor().rotateGroup(ctx, { group: groupOf(userId) });
  },
});

/**
 * Starts a user's job on the app's worker. Internal, and `userId` is
 * trusted: the app's own code calls or schedules it after deciding the user
 * may start a job (from `ctx.auth` in its own public function), and limits
 * how often, since each start releases that user's data key.
 */
export const startWorker = internalMutation({
  args: { userId: v.string() },
  returns: v.null(),
  handler: async (ctx, { userId }): Promise<null> => {
    await ctx.scheduler.runAfter(0, internal.usage.dispatchToWorker, {
      userId,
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
    // HTTPS only, checked before anything is released. The URL must point
    // straight at the worker, with no redirect: `fetch` follows a 307/308
    // with the same body, which would carry the key to wherever it points.
    if (new URL(url).protocol !== "https:") {
      throw new Error("EXAMPLE_WORKER_URL must be an https: URL");
    }
    const secrets = secretsFor();
    const group = groupOf(userId);
    // Nothing to send: no release (each one is recorded and widens exposure).
    if ((await secrets.list(ctx, { group })).length === 0) return null;
    // Release first, then read the ciphertexts. A `rotateGroup` between the
    // two would pair an old key with new ciphertexts (the worker's
    // `openSealed` refuses that pair), so a mismatch releases once more;
    // still different means the group is being rotated now: fail, retry later.
    let key = await secrets.releaseKey(ctx, { group, purpose: "worker" });
    const sealed = await secrets.sealed(ctx, { group });
    if (sealed === null || sealed.secrets.length === 0) return null;
    if (key.dekVersion !== sealed.dekVersion) {
      key = await secrets.releaseKey(ctx, { group, purpose: "worker" });
      if (key.dekVersion !== sealed.dekVersion) {
        throw new Error(
          `group "${group}" was rotated during the release; try again`,
        );
      }
    }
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
 * The app's own inbound-webhook signing secret: one app-wide value on the
 * `app` env keyring (no tenant), which, unlike a KMS keyring's, can be read
 * in a query or mutation too.
 */
const WEBHOOK_SECRET = { group: "app:webhooks", name: "signing" };

/**
 * Sets the webhook signing secret the sender gave you. Internal, for an
 * admin (`npx convex run`, or the dashboard); an action, because the first
 * call creates the group and its data key.
 */
export const setWebhookSecret = internalAction({
  args: { secret: v.string() },
  returns: v.null(),
  handler: async (ctx, { secret }): Promise<null> => {
    await secretsFor().put(ctx, {
      ...WEBHOOK_SECRET,
      value: credential(secret, "a webhook signing secret"),
      keyring: "app",
    });
    return null;
  },
});

/** Hex to bytes, or null for anything that isn't even-length hex. */
function fromHex(hex: string): Uint8Array<ArrayBuffer> | null {
  if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) return null;
  return new Uint8Array(
    hex.match(/../g)?.map((b) => Number.parseInt(b, 16)) ?? [],
  );
}

/**
 * Whether `signature` (hex HMAC-SHA256 of `body`) was made with the webhook
 * signing secret. A query: the secret is read and used here, and only the
 * answer leaves. The app's HTTP action calls it with `ctx.runQuery` before
 * acting on a delivery.
 */
export const verifyWebhook = internalQuery({
  args: { body: v.string(), signature: v.string() },
  returns: v.boolean(),
  handler: async (ctx, { body, signature }): Promise<boolean> => {
    const got = await secretsFor().get(ctx, WEBHOOK_SECRET);
    if (!got.ok) throw new Error("the webhook signing secret is not set");
    const mac = fromHex(signature);
    if (mac === null) return false;
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(got.value),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
    // `verify` compares in constant time.
    return await crypto.subtle.verify("HMAC", key, mac, enc.encode(body));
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
