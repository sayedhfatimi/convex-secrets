# Tenants

Every call takes an optional `tenant`, so one deployment can keep many customers' secrets apart, and a single-tenant deployment never sets it. This page says what a tenant changes, where it must come from, and how to give each tenant its own KMS key.

## What a tenant changes

- **A group is unique by tenant and name.** The group `integrations` of tenant `acme` and the group `integrations` of tenant `globex` are two groups, each with its own data key.
- **It is bound into the ciphertext.** A value's associated data and an env keyring's wrapped data key include the tenant, so one tenant's ciphertext copied under another's group fails with `integrity`.
- **It is in the KMS encryption context** as `cs:tenant`, so an IAM policy can give one tenant's credentials only that tenant's groups (`"kms:EncryptionContext:cs:tenant": "acme"`), and CloudTrail shows which tenant each call was for.
- **Events can be paged by tenant**, and the credentials callback receives it.

Leave it out everywhere in a single-tenant app: no tenant is not the same as a tenant called `""` (which isn't allowed).

## Where it comes from

The component can't see `ctx.auth`, so it trusts the tenant and group your function passes. **Derive them from the signed-in identity or your own tables, never from a client's arguments**: a client that could name the tenant could read another customer's secrets.

```ts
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
```

```ts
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
```

```ts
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
```

An internal function may take a tenant as an argument when only your own code calls it, after deciding who may do what.

## Per-tenant KMS keys

A KMS keyring's credentials callback may return a `keyArn` for the tenant: that tenant's new groups are made under its own KMS key, and KEK rotation and moves target it. Unwrapping never uses it: it is pinned to the ARN stored with each group, so changing a tenant's key never breaks its existing groups (run `rotateKek` to move them).

```ts
/**
 * Each team's own KMS key, where it has one: deleting a team's data for good
 * is then scheduling its key's deletion. A key ARN is not a secret.
 */
export const TEAM_KEYS: Record<string, string> = {
  acme: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};
```

```ts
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
```

**Crypto-shredding:** deleting a tenant's data for good is `deleteGroup` for each of its groups, then scheduling its KMS key's deletion, which also makes every copy anywhere (backups, exports) unreadable once the key is gone. A key released to a worker before that keeps opening what it was released for.

A deployment per customer needs none of this: each deployment declares its own key.
