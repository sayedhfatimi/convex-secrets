/**
 * Code samples for the README and the docs' pages that the example app
 * itself doesn't need. Every sample in the docs is copied verbatim from this
 * file or from the app's own files (`secrets.ts`, `credentials.ts`,
 * `usage.ts`, `crons.ts`, `convex.config.ts`), and `samples.test.ts` holds
 * each copy to them, so `tsc` checks every sample against the real API.
 * `readmeExamples.test.ts` runs them against the fake KMS.
 */
import type { Auth } from "convex/server";
import { ConvexError, v } from "convex/values";
import {
  type Credentials,
  credentialsArgs,
  type EventsPage,
  type JobStatus,
  type ReleasedKey,
  type SealedGroup,
  Secrets,
  SecretsError,
} from "../../src/client/index.js";
import { openSealed } from "../../src/envelope.js";
import { components, internal } from "./_generated/api";
import {
  type ActionCtx,
  action,
  internalAction,
  internalMutation,
  internalQuery,
  mutation,
  type QueryCtx,
  query,
} from "./_generated/server";
import { secretsFor } from "./secrets";

// --- Env keyrings: groups made ahead, then puts from mutations ---------------

/** The app's settings: one group on the `app` env keyring, no tenant. */
const SETTINGS = "app:settings";

/**
 * Makes the settings group and its data key. An action: a data key is made
 * only in an action. Run it once (`npx convex run`); a second run returns
 * `{ created: false }` and changes nothing.
 */
export const createSettings = internalAction({
  args: {},
  returns: v.object({ created: v.boolean(), dekVersion: v.number() }),
  handler: async (ctx) => {
    return await secretsFor().createGroup(ctx, {
      group: SETTINGS,
      keyring: "app",
    });
  },
});

/**
 * Stores a setting from a mutation: the group exists and its keyring is an
 * env keyring, so the put runs in the mutation's own transaction, with the
 * app's other writes.
 */
export const setSetting = internalMutation({
  args: { name: v.string(), value: v.string() },
  returns: v.null(),
  handler: async (ctx, { name, value }): Promise<null> => {
    await secretsFor().put(ctx, { group: SETTINGS, name, value });
    return null;
  },
});

// --- Tenants ---------------------------------------------------------------------

/**
 * The caller's team, from a claim the app's identity provider puts in the
 * token (`team_id` here): never from an argument.
 */
async function myTeam(ctx: { auth: Auth }): Promise<string> {
  const identity = await ctx.auth.getUserIdentity();
  if (identity === null) throw new ConvexError("not signed in");
  const team = identity.team_id;
  if (typeof team !== "string" || team === "") {
    throw new ConvexError("not in a team");
  }
  return team;
}

/**
 * Each team's own KMS key, where it has one: deleting a team's data for good
 * is then scheduling its key's deletion. A key ARN is not a secret.
 */
export const TEAM_KEYS: Record<string, string> = {
  acme: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};

/**
 * The credentials callback of the `teams` keyring: the app's AWS key, and
 * the team's own key ARN for new wraps. The component never uses `keyArn`
 * to unwrap: it pins the ARN stored with the group.
 */
export const teamCredentials = internalQuery({
  args: credentialsArgs,
  handler: async (_ctx, args): Promise<Credentials | null> => {
    const accessKeyId = process.env.EXAMPLE_AWS_ACCESS_KEY_ID;
    const secretAccessKey = process.env.EXAMPLE_AWS_SECRET_ACCESS_KEY;
    if (!accessKeyId || !secretAccessKey) return null;
    const keyArn =
      args.tenant === undefined ? undefined : TEAM_KEYS[args.tenant];
    return {
      accessKeyId,
      secretAccessKey,
      ...(keyArn === undefined ? {} : { keyArn }),
    };
  },
});

/**
 * A multi-tenant app's secrets: one KMS keyring, each team a tenant. The
 * fixed `context` entry goes into every KMS call's encryption context, so
 * an IAM policy can allow this app's calls and no other's.
 */
export function teamSecrets(): Secrets {
  return new Secrets(components.secrets, {
    keyrings: {
      teams: {
        kek: "aws-kms",
        keyId: process.env.EXAMPLE_KMS_KEY_ID ?? "",
        credentials: { query: internal.readmeExamples.teamCredentials },
        context: { app: "example" },
      },
    },
  });
}

/** Saves the caller's team's CRM key: the team is the tenant, from `ctx.auth`. */
export const saveTeamCrmKey = action({
  args: { apiKey: v.string() },
  returns: v.null(),
  handler: async (ctx, { apiKey }): Promise<null> => {
    const tenant = await myTeam(ctx);
    await teamSecrets().put(ctx, {
      tenant,
      group: "integrations",
      name: "crm",
      value: apiKey,
      hint: "last4",
      keyring: "teams",
    });
    return null;
  },
});

/** The caller's team's integrations: names and hints, never values. */
export const teamIntegrations = query({
  args: {},
  returns: v.array(
    v.object({ name: v.string(), hint: v.optional(v.string()) }),
  ),
  handler: async (ctx) => {
    const tenant = await myTeam(ctx);
    const listed = await teamSecrets().list(ctx, {
      tenant,
      group: "integrations",
    });
    return listed.map(({ name, hint }) => ({
      name,
      ...(hint === undefined ? {} : { hint }),
    }));
  },
});

// --- Errors ------------------------------------------------------------------------

/**
 * What a client sees of a `SecretsError`: its code, as a `ConvexError`. A
 * plain error thrown from a public function reaches a production client as
 * "Server Error", and its message names the group and the secret.
 */
function forClient(e: unknown): never {
  if (e instanceof SecretsError) throw new ConvexError({ code: e.code });
  throw e;
}

/**
 * Whether the caller's saved key for `service` can be read now: `not_found`,
 * `access_denied` and the rest reach the client as their code.
 */
export const canReadMyKey = action({
  args: { service: v.string() },
  returns: v.boolean(),
  handler: async (ctx, { service }): Promise<boolean> => {
    const identity = await ctx.auth.getUserIdentity();
    if (identity === null) throw new ConvexError("not signed in");
    const group = `user:${identity.subject}`;
    try {
      await secretsFor().getOrThrow(ctx, { group, name: service });
      return true;
    } catch (e) {
      return forClient(e);
    }
  },
});

// --- Rotation and moves ------------------------------------------------------------

/**
 * Re-wraps every `app` group under the keyring's highest KEK version, after
 * a new version was added to `SECRETS_KEKS`. Returns the job's id; the job
 * runs on the scheduler, 100 groups a page. Running it again resumes an
 * unfinished job.
 */
export const rotateAppKek = internalMutation({
  args: {},
  returns: v.object({ jobId: v.string() }),
  handler: async (ctx) => {
    return await secretsFor().rotateKek(ctx, { keyring: "app" });
  },
});

/** A rotation job's progress: groups done, groups it could not reach, finished. */
export const rotation = internalQuery({
  args: { jobId: v.string() },
  handler: async (ctx, { jobId }): Promise<JobStatus | null> => {
    return await secretsFor().job(ctx, { jobId });
  },
});

/**
 * Moves an app-wide group from the `app` env keyring to the `users` KMS
 * keyring: its data key is unwrapped under `app` and wrapped by KMS. The
 * values, and any key released before, are unchanged.
 */
export const moveToKms = internalAction({
  args: { group: v.string() },
  returns: v.null(),
  handler: async (ctx, { group }): Promise<null> => {
    await secretsFor().moveGroup(ctx, { group, to: "users" });
    return null;
  },
});

// --- Events ------------------------------------------------------------------------

/** How long events are kept: 90 days. */
const KEEP_EVENTS_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * Deletes events older than 90 days, 500 a call, scheduling itself again
 * while more remain. `crons.ts` runs it daily.
 */
export const pruneEvents = internalMutation({
  args: {},
  returns: v.null(),
  handler: async (ctx): Promise<null> => {
    const before = Date.now() - KEEP_EVENTS_MS;
    const { more } = await secretsFor().pruneEvents(ctx, { before });
    if (more) {
      await ctx.scheduler.runAfter(0, internal.readmeExamples.pruneEvents, {});
    }
    return null;
  },
});

/** One page of a user's history, newest first: pass `cursor` back for the next. */
export const userHistory = internalQuery({
  args: { userId: v.string(), cursor: v.optional(v.string()) },
  handler: async (ctx, { userId, cursor }): Promise<EventsPage> => {
    return await secretsFor().events(ctx, {
      group: `user:${userId}`,
      limit: 50,
      ...(cursor === undefined ? {} : { cursor }),
    });
  },
});

// --- The sibling components' credentials --------------------------------------------

/** The deployment's provider keys: one group on the `app` env keyring. */
const PROVIDERS = "app:providers";

/** Stores a provider key (an admin runs it with `npx convex run`). */
export const setProviderKey = internalAction({
  args: { name: v.string(), value: v.string() },
  returns: v.null(),
  handler: async (ctx, { name, value }): Promise<null> => {
    await secretsFor().put(ctx, {
      group: PROVIDERS,
      name,
      value,
      hint: "last4",
      keyring: "app",
    });
    return null;
  },
});

/**
 * The Resend API key, for convex-email's `credentials` action. It runs in
 * an action, so the key could be on any keyring, KMS included.
 */
export async function resendApiKey(ctx: ActionCtx): Promise<string> {
  return await secretsFor().getOrThrow(ctx, {
    group: PROVIDERS,
    name: "resend-api-key",
  });
}

/**
 * The bucket's secret access key, for convex-objects' `credentials` query.
 * It runs in a query (a link is signed in a query or mutation), so the key
 * must be on an env keyring: a KMS keyring's would throw `wrong_context`.
 */
export async function bucketSecretKey(ctx: QueryCtx): Promise<string> {
  return await secretsFor().getOrThrow(ctx, {
    group: PROVIDERS,
    name: "r2-secret-access-key",
  });
}

/**
 * A tenant's own Hetzner token, for convex-fleet's `credentials` handle
 * declared as an action. `null` only when the tenant saved none, which
 * convex-fleet reads as "no credentials here"; any failure throws.
 */
export async function hetznerToken(
  ctx: ActionCtx,
  tenant: string,
): Promise<string | null> {
  const got = await secretsFor().get(ctx, {
    tenant,
    group: "providers",
    name: "hetzner",
  });
  return got.ok ? got.value : null;
}

// --- The worker ----------------------------------------------------------------------

/**
 * The app's own public start for a user's worker job: the user comes from
 * `ctx.auth`, and the app's policy (a plan check, a rate limit: each start
 * releases the user's data key) goes here before `startWorker` is scheduled.
 */
export const startMyJob = mutation({
  args: {},
  returns: v.null(),
  handler: async (ctx): Promise<null> => {
    const identity = await ctx.auth.getUserIdentity();
    if (identity === null) throw new ConvexError("not signed in");
    await ctx.scheduler.runAfter(0, internal.usage.startWorker, {
      userId: identity.subject,
    });
    return null;
  },
});

/** Whether two strings are equal, compared as SHA-256 digests (constant time). */
async function sameToken(a: string, b: string): Promise<boolean> {
  const digest = async (s: string) =>
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)),
    );
  const [x, y] = await Promise.all([digest(a), digest(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++)
    diff |= (x[i] as number) ^ (y[i] as number);
  return diff === 0;
}

/**
 * On the worker, outside Convex: a job the app's `dispatchToWorker` POSTed,
 * opened with only `@sayedhfatimi/convex-secrets/envelope`. Returns the
 * user's values by name, or `null` for a request without the worker's
 * token. The values stay in the worker's memory.
 */
export async function openJob(
  request: Request,
  workerToken: string,
): Promise<Record<string, string> | null> {
  const auth = request.headers.get("authorization") ?? "";
  if (!(await sameToken(auth, `Bearer ${workerToken}`))) return null;
  const { key, sealed } = (await request.json()) as {
    key: ReleasedKey;
    sealed: SealedGroup;
  };
  return await openSealed(key, sealed);
}
