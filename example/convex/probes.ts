import { type Infer, v } from "convex/values";
import { SecretsError } from "../../src/client/index.js";
import {
  internalAction,
  internalMutation,
  internalQuery,
} from "./_generated/server";
import { secretsFor } from "./secrets";

/**
 * For the backend probes only (`example/scripts/backend-probes.ts`, run by
 * CI's `backend` job against a self-hosted backend and a fake KMS): each
 * calls one `Secrets` method from the context the probe needs (a query, a
 * mutation or an action) and answers what happened, a `SecretsError` as its
 * code and message, so the probe script can check it. All internal: only the
 * admin key reaches them. They read and release test values the probes
 * themselves put; they are not samples, and the docs copy nothing from here.
 * Each refuses unless the deployment's `EXAMPLE_PROBES` is `1` (set by CI's
 * `backend` job and the local probe run, nowhere else).
 */

/** Throws unless this deployment runs the backend probes. */
function probesOnly(): void {
  if (process.env.EXAMPLE_PROBES !== "1") {
    throw new Error("probe functions are off: EXAMPLE_PROBES is not 1");
  }
}

const vOutcome = v.union(
  v.object({ ok: v.literal(true), value: v.any() }),
  v.object({ ok: v.literal(false), code: v.string(), message: v.string() }),
);
type Outcome = Infer<typeof vOutcome>;

/** `fn`'s value (`null` for none), or the `SecretsError` it threw. */
async function outcome(fn: () => Promise<unknown>): Promise<Outcome> {
  probesOnly();
  try {
    return { ok: true, value: (await fn()) ?? null };
  } catch (e) {
    if (e instanceof SecretsError) {
      return { ok: false, code: e.code, message: e.message };
    }
    throw e;
  }
}

const secret = { group: v.string(), name: v.string() };

export const createGroup = internalAction({
  args: { group: v.string(), keyring: v.string() },
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().createGroup(ctx, args)),
});

export const putInMutation = internalMutation({
  args: { ...secret, value: v.string(), keyring: v.optional(v.string()) },
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().put(ctx, args)),
});

export const putInAction = internalAction({
  args: { ...secret, value: v.string() },
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().put(ctx, args)),
});

export const getInQuery = internalQuery({
  args: secret,
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().get(ctx, args)),
});

export const getInAction = internalAction({
  args: secret,
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().get(ctx, args)),
});

/**
 * Asks the runtime for a new key from a mutation, as the component never
 * does: the backend refuses cryptographic randomness in a transaction, and
 * convex-test can't show that.
 */
export const generateKeyInMutation = internalMutation({
  args: {},
  returns: v.union(
    v.object({ allowed: v.literal(true) }),
    v.object({ refused: v.string() }),
  ),
  handler: async () => {
    probesOnly();
    try {
      await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
        "encrypt",
      ]);
      return { allowed: true as const };
    } catch (e) {
      return { refused: e instanceof Error ? e.message : String(e) };
    }
  },
});

/** The group's key, then its ciphertexts, for the probe to open with `./envelope`. */
export const release = internalAction({
  args: { group: v.string() },
  returns: vOutcome,
  handler: (ctx, { group }) =>
    outcome(async () => {
      const secrets = secretsFor();
      const key = await secrets.releaseKey(ctx, { group, purpose: "probe" });
      const sealed = await secrets.sealed(ctx, { group });
      return { key, sealed };
    }),
});

export const rotateKek = internalMutation({
  args: { keyring: v.string() },
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().rotateKek(ctx, args)),
});

export const job = internalQuery({
  args: { jobId: v.string() },
  handler: (ctx, args) => {
    probesOnly();
    return secretsFor().job(ctx, args);
  },
});

export const check = internalAction({
  args: { keyring: v.optional(v.string()) },
  returns: vOutcome,
  handler: (ctx, args) => outcome(() => secretsFor().check(ctx, args)),
});

/** The version numbers in this function's own `SECRETS_KEKS`, never a key. */
function ownVersions(): number[] {
  return (process.env.SECRETS_KEKS ?? "")
    .split(",")
    .filter(Boolean)
    .map((entry) => Number(entry.split(":")[1]));
}

/**
 * One action that stays running while `SECRETS_KEKS` changes. It reads the
 * `app` versions (the component's, through `check`, and its own
 * `process.env`), puts `live-read` in `group`, polls up to a minute for the
 * `live-changed` the probe script puts after `convex env set`, then reads
 * both again. On the self-hosted backend a component call made afterwards
 * gets the new value, while a variable this action had already read still
 * shows the old value.
 */
export const liveEnv = internalAction({
  args: { group: v.string() },
  returns: vOutcome,
  handler: (ctx, { group }) =>
    outcome(async () => {
      const secrets = secretsFor();
      const versions = async () => ({
        component:
          (await secrets.check(ctx, { keyring: "app" }))[0]?.versions ?? [],
        own: ownVersions(),
      });
      const before = await versions();
      await secrets.put(ctx, { group, name: "live-read", value: "1" });
      let signalled = false;
      for (let i = 0; i < 60 && !signalled; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        signalled = (await secrets.get(ctx, { group, name: "live-changed" }))
          .ok;
      }
      return { signalled, before, after: await versions() };
    }),
});
