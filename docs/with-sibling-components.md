# With the sibling components

convex-email, convex-fleet and convex-objects each ask your app for provider keys through a credentials callback of your own, and keep nothing. Those keys can live in convex-secrets instead of plain environment variables: the callback reads them from here, per call. Which keyring a key can be on depends on where the sibling calls its callback, since a KMS keyring can be read only from an action ([Reads and writes](reads-and-writes.md)).

| Component      | Its callback runs in                               | Keyrings it can read                        |
| -------------- | -------------------------------------------------- | ------------------------------------------- |
| convex-email   | an action (`credentials`)                          | env or KMS                                  |
| convex-fleet   | a query or an action, as you declare `credentials` | env from a query; env or KMS from an action |
| convex-objects | a query: links are signed in queries and mutations | **env only**                                |

The samples below keep the deployment's provider keys in one group, `app:providers`, on the `app` env keyring. An admin stores each one once:

```ts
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
```

## convex-email

convex-email's `credentials` callback is an internal action, so its keys can be on any keyring. Read the key there and return it in the shape convex-email expects:

```ts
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
```

In the callback, `apiKey: await resendApiKey(ctx)` replaces `process.env.RESEND_API_KEY`. Each send then reads the key: one call to the component, and for a KMS keyring one KMS `Decrypt`.

## convex-fleet

convex-fleet's `credentials` handle is `{ query }` or `{ action }`. Declared as an action, it can read a tenant's own provider token from any keyring. convex-fleet reads `null` as "this account has no credentials here" and skips it quietly, so answer `null` only when there is none, and let every failure throw:

```ts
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
```

## convex-objects

convex-objects signs upload and download links in queries and mutations, and calls its `credentials` query there. So a bucket key it reads from convex-secrets **must be on an env keyring**: a KMS keyring's group read from a query fails with `wrong_context`.

```ts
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
```

Return it as the `secretAccessKey` of the credentials convex-objects expects. A key that must stay in KMS can't serve convex-objects' query-time signing; keep that one in an env keyring, scoped as narrowly as the bucket allows.

## Why bother

- The keys are encrypted at rest under a key-encryption key, bound to where they belong, and every change is an event.
- An admin rotates a provider key with one `put`; the sibling picks it up on its next call, with no redeploy.
- A per-tenant key (a customer's own Hetzner token, a customer's own Resend key) is a group per tenant rather than an environment variable per customer.
