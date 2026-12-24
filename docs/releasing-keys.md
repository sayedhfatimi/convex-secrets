# Releasing keys

Some secrets are used outside Convex: a trading bot on its own server needs the exchange keys of the user it trades for. For that, a group's data key (DEK) can be released, on purpose, to your app, which hands it to a worker it trusts; the worker opens the group's ciphertexts with `@sayedhfatimi/convex-secrets/envelope`. This page covers when a release is allowed, how the key and the ciphertexts reach the worker, and what rotation does to a released key.

## A released key leaves the component's protection

Inside the component, a DEK exists unwrapped only for the length of one call, in memory. A released key is the DEK itself, as base64: whoever holds it can open every value of the group, now and until the group's DEK is rotated, with no KMS call, no IAM policy and no record. Treat it as the secrets themselves.

- **Only a keyring declared `releasable: true` allows a release.** It is off by default, so a release is visible in review. Keep releasable groups on a keyring of their own.
- **Every release is recorded**, as a `key_released` event with the tenant, group, keyring and the purpose you give.
- **For a KMS keyring**, the credentials callback is asked with purpose `release`, so it can refuse a release it doesn't expect, and the release is a KMS `Decrypt` in CloudTrail.
- **Send the key to the worker over an authenticated channel**: HTTPS to the worker, with a credential only the worker holds, or the worker calling your app's authenticated endpoint. **Never put it in a boot script or user data**, which any process on a VM can read from the provider's metadata service for the life of the VM, and which the provider keeps. Never send it to a browser.
- Release only to code you would trust with the values. If the worker is compromised, so are the group's secrets.

## The flow

1. Your app decides the user may start a job, in its own public function, from `ctx.auth`, with its own policy and rate limit (each start releases a key):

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

2. `startMyJob` schedules the example's internal `startWorker` mutation, which takes the trusted `userId` and schedules the internal action `dispatchToWorker`:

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

3. `dispatchToWorker` releases the key, reads the group's ciphertexts with `sealed`, checks the two DEK versions match (a `rotateGroup` between the two calls would pair an old key with new ciphertexts), and posts both to the worker over HTTPS with the worker's token:

```ts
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
```

4. The worker checks the token and opens the values with `openSealed`, using only the envelope entry, with no Convex dependency:

```ts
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
```

A worker that subscribes to `sealed` through your app's own authorised query sees changes reactively instead: new values, and a new `dekVersion` when the key it holds no longer opens them.

## What rotation does to a released key

- **KEK rotation keeps it valid.** `rotateKek` re-wraps the DEK under a new key-encryption key; the DEK itself is unchanged, and so is every ciphertext.
- **Moving the group keeps it valid**, for the same reason.
- **DEK rotation invalidates it.** `rotateGroup` makes a new DEK and re-encrypts the group's values under it, bumping `dekVersion`. The worker's `openSealed` refuses the old key with `integrity` (`release the group's key again`), and the worker needs a new release.

So **rotating a group's DEK is how to cut a worker whose key leaked off from future values**. It doesn't undo the leak: whatever the leaked key opened was exposed, and those secrets must be rotated at their source (a new exchange key, a new API key), then put again.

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

## Deleting a group

`deleteGroup` removes the wrapped DEK, so the component can't open the group again. It doesn't reach a worker that already holds the key, which keeps opening the ciphertexts it was sent.
