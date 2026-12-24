# Get started

This page takes an app from nothing to a first secret stored, listed and used: install the package, mount the component with its one environment variable, make a key, write the `Secrets` client and a credentials callback, and run the readiness check. The example app in [`example/convex`](../../example/convex) is the working version of every file here, and its tests run it against a fake KMS.

## Install

```sh
bun add @sayedhfatimi/convex-secrets
# or: npm install @sayedhfatimi/convex-secrets
```

It needs `convex` `^1.51.1`, and runs in Convex's default runtime: no Node actions, no AWS SDK. It works on Convex Cloud and on a self-hosted backend.

## Mount the component

In `convex/convex.config.ts`, mount the component and pass it the `SECRETS_KEKS` variable. The app declares the variable too, optional, and passes it as a reference:

<!-- sample: condensed -->
```ts
import { defineApp } from "convex/server";
import { v } from "convex/values";
import secrets from "@sayedhfatimi/convex-secrets/convex.config.js";

// The app declares the variable too, and binds it rather than passing a
// literal. Optional on both sides: an app with only KMS keyrings leaves it unset.
const app = defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } });
app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } });

export default app;
```

Never write a key into `convex.config.ts`, as a literal or as `process.env.SECRETS_KEKS`: either is baked into the pushed config. `app.env.SECRETS_KEKS` is resolved by each deployment from its own environment ([Env keys](../env-keys.md)).

## Make a key

An env keyring's key-encryption key (KEK) is 32 random bytes, standard base64, in an entry `<keyring>:<version>:<key>`. Make one for the keyring `app`, version 1, and pipe it straight into the deployment's environment: `convex env set` reads the value from stdin when none is given, so the key never appears on screen, in shell history or in a process's arguments:

```sh
printf 'app:1:%s' "$(openssl rand -base64 32)" | npx convex env set SECRETS_KEKS
```

The CLI also accepts an empty stdin, so a typo in the pipe can set an empty variable without complaint: run the [readiness check](#check-the-keyrings) next, and confirm its `keks present` step passes for `app`.

Use a different key on every deployment (dev, preview, prod), and keep a copy where you keep your other production keys: **a lost KEK makes every group under it unreadable**. Each keyring and each version has its own entry; [Env keys](../env-keys.md) covers adding a version and rotating.

An app that stores users' secrets under AWS KMS also needs a KMS key and an IAM user or role for the component: [AWS KMS](../aws-kms.md) gives the key policy and the least-privilege IAM policy. You can start with an env keyring alone, and move groups to KMS later ([From env keys to AWS KMS](../guides/env-to-kms.md)).

## Write the client

`convex/secrets.ts` declares the keyrings. The example builds its client on each call, inside a handler, so a changed key id applies from the next call without a redeploy; an app with fixed settings can build it once at module level:

```ts
/**
 * The app's handle on its secrets, built on each call (inside a handler),
 * so a changed environment variable applies from the next call, without a
 * redeploy. Two keyrings:
 *
 * - `app`: an env keyring, its KEKs in `SECRETS_KEKS` (bound to the
 *   component in `convex.config.ts`). Its groups can be read and written
 *   from queries and mutations too.
 * - `users`: an AWS KMS keyring for users' API keys, its key ARN in
 *   `EXAMPLE_KMS_KEY_ID` and its AWS key read by `credentials.ts`. A
 *   changed key id applies to new groups (and to `rotateKek`); existing
 *   groups keep reading with the ARN stored with them. `releasable`, so a
 *   user's key can go to the worker in `usage.ts`. Declared only when
 *   `EXAMPLE_KMS_KEY_ID` is set: a deployment without it has the `app`
 *   keyring alone, and a call naming `users` is refused as undeclared.
 */
export function secretsFor(): Secrets {
  const keyrings: Record<string, KeyringDecl> = { app: { kek: "env" } };
  const keyId = process.env.EXAMPLE_KMS_KEY_ID;
  if (keyId) {
    keyrings.users = {
      kek: "aws-kms",
      keyId,
      credentials: { query: internal.credentials.aws },
      releasable: true,
    };
  }
  return new Secrets(components.secrets, {
    keyrings,
  });
}
```

The KMS keyring's AWS key comes from a callback the component calls for each KMS call. `awsEnvCredentials` builds one that reads the key from environment variables, by name:

```ts
/**
 * The only place an AWS key is read. The component calls it for each KMS
 * call (with the keyring, the tenant, the purpose and the key ARN), uses the
 * answer in memory and keeps nothing. It reads the variables by name, so the
 * key lives in the deployment's environment, never in code; with either one
 * unset it answers `null` and the component refuses the call with
 * `credentials_failed`.
 */
export const aws = awsEnvCredentials({
  accessKeyId: "EXAMPLE_AWS_ACCESS_KEY_ID",
  secretAccessKey: "EXAMPLE_AWS_SECRET_ACCESS_KEY",
  sessionToken: "EXAMPLE_AWS_SESSION_TOKEN",
});
```

## Store, list and use a secret

Each user's API keys are one group, named from the signed-in user. The group comes from `ctx.auth`, never from an argument, so a caller reaches only their own:

```ts
/**
 * The signed-in user's group. `subject` is the user's id at the app's one
 * identity provider (an app with several would use `tokenIdentifier`).
 */
async function myGroup(ctx: { auth: Auth }): Promise<GroupName> {
  const identity = await ctx.auth.getUserIdentity();
  if (identity === null) throw new ConvexError("not signed in");
  return groupOf(identity.subject);
}
```

Saving a key creates the user's group on the first call, which makes a data key, so it is an action:

```ts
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
```

Listing returns names and hints, never values, so the user's settings page can show `••••abcd`:

```ts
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
```

Using a key reads it on the server, sends it to the one URL its service allows, and returns only whether the call worked:

```ts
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
```

No sample returns a value to a client. [Users' API keys](../guides/users-api-keys.md) walks through the whole flow.

## Check the keyrings

The readiness check runs a round trip through each keyring and reports each step:

```ts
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
```

```sh
npx convex run usage:checkKeyrings
```

An env keyring reports the versions present; a KMS keyring reports the credentials, the key, the round trip and its latency, and ranked likely fixes when AWS refuses ([Check](../check.md)).

## Next

- [Keyrings](../keyrings.md) and [Reads and writes](../reads-and-writes.md): which keyring for which secret, and which function can read it.
- [Security](../security.md): what this protects against, and what it doesn't.
- [API reference](../reference/README.md): every method.
