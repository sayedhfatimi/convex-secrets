# Users' API keys

This guide builds the most common use: each user saves their own keys for upstream services (an OpenAI key, a GitHub token), sees them listed by a hint, and your app uses them on the server, never returning one to a browser. It is the example app's `usage.ts`, end to end, on a KMS keyring with a releasable key for a worker.

## The keyring

User keys go on the `users` KMS keyring, declared `releasable: true` because the app's worker needs them too. The client is built on each call, so a new key id applies without a redeploy ([Get started](../get-started/README.md#write-the-client)).

## One group per user, from the signed-in identity

```ts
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
```

Every public function derives the group from the signed-in user: no argument names a user, a group or a tenant, so a caller can reach only their own keys.

## Bind each key to its service

A key is stored under its service's name and sent only to that service's URL, so a user's GitHub token can never be sent to another host by a mistyped service name:

```ts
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
```

Check what a user pastes before storing it, without echoing it in the error:

```ts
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
```

## Save, list, use, delete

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

```ts
/** Deletes the user's key for `service`; false when there was none. */
export const deleteApiKey = mutation({
  args: { service: vService },
  returns: v.boolean(),
  handler: async (ctx, { service }): Promise<boolean> => {
    const group = await myGroup(ctx);
    return await secretsFor().delete(ctx, { group, name: service });
  },
});
```

- `saveApiKey` and `useApiKey` are actions: the first makes a data key on a user's first save, and a KMS keyring's value can be read only in an action.
- `listApiKeys` is a reactive query: it reads names and hints, which need no key.
- `deleteApiKey` is a mutation: deleting needs no key either.
- Nothing returns a value. `useApiKey` returns whether the upstream call worked.

## Pass errors to the client by code

A `SecretsError` escaping a public function reaches a production client as "Server Error". Map the codes a user can act on ([Errors](../errors.md#in-a-public-function)).

## Hand a user's keys to a worker

When the user's keys are needed outside Convex (a bot trading with them, say), the app releases the user's data key to its worker. The app decides who may start a job, in its own public function:

```ts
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
```

```ts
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
```

The release itself, the matching `sealed` records, and the worker that opens them are on [Releasing keys](../releasing-keys.md#the-flow).

## When a key leaks

If the worker or a release is compromised, rotate the user's data key: keys released before stop opening the values. Then have the user replace their upstream keys, since whatever leaked was exposed:

```ts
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
```
