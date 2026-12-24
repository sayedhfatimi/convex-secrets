# Groups and secrets

Every secret belongs to a group, and each group has one data key (DEK) that encrypts all its secrets. This page covers what a group is for, how secrets are named, the limits, hints, making a group ahead of its first put, and deleting.

## One data key per group

A group is identified by an optional tenant and a name your app chooses: `user:<id>`, `author:<id>`, `instance`, `app:settings`. It is created under one keyring, and its DEK is wrapped by that keyring's key-encryption key. A secret is identified by its group and its name (`openai`, `bybit-key`, `resend-api-key`); a single secret is simply a group of one.

Group secrets that are used together:

- **One key opens them all.** A released key opens every value of its group, with one KMS call for the release ([Releasing keys](releasing-keys.md)), and `rotateGroup` re-encrypts them together. (Each `get` from an action is still one KMS `Decrypt`.)
- **Deleting the group** removes its wrapped DEK, so nothing encrypted under it can be opened through the component again.
- **One user's or customer's secrets, one group**, named from your app's own id for them, gives each its own DEK.

## Names and limits

| What                    | Limit                                                |
| ----------------------- | ---------------------------------------------------- |
| A tenant, group or name | 1 to 128 printable characters, no control characters |
| A value                 | a string of at most 32 KiB in UTF-8                  |
| Secrets in a group      | at most 100, so a group is rotated in one step       |
| A `{ text }` hint       | at most 64 characters                                |

"Printable" also leaves out line and paragraph separators, invisible format characters (Unicode category Cf, which includes bidi controls, zero-width characters, the soft hyphen and tag characters), unassigned code points and a few other invisible characters (U+034F, U+115F, U+1160, U+17B4, U+17B5, U+3164 and U+FFA0), any of which can make a name display as another. That also refuses emoji joined with a zero-width joiner, such as 👨‍👩‍👧, flags spelt with tag characters, such as 🏴󠁧󠁢󠁥󠁮󠁧󠁿, and the zero-width non-joiner of Persian and Indic spelling: use plain ids for groups and names. Variation selectors (U+FE0E, U+FE0F and the Mongolian ones) are allowed on purpose, because emoji and Mongolian spelling need them, so a name with U+FE0F and the same name without it are two names that look alike.

The names are your data, stored in plain text, and they appear in errors, events and (for KMS) CloudTrail. Use ids, not personal details: `user:<id>`, never an email address.

A value is AES-256-GCM encrypted under the group's DEK with a fresh nonce, and bound to its tenant, group and name through the associated data, so a ciphertext copied to another row fails with `integrity` rather than opening as the wrong secret ([Stored format](format.md)).

## Hints

A hint is a short plain-text label stored beside the value, for a settings page: `put`'s `hint` is `"last4"` (`••••abcd`), `"first8"` (`sk-live-••••`), `{ text }` for your own, or `"none"` (the default). At least 4 characters always stay hidden: a value too short for that gets `••••` alone. `list` returns names and hints, never values:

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

A hint is not encrypted. Never put more of a value in one than you would show on screen.

## Making a group ahead

A new group needs a new DEK, and a DEK is made only in an action ([Reads and writes](reads-and-writes.md)). An action's `put` with `keyring` makes the group on its first call. For an env keyring whose secrets are written from mutations, make the group once, ahead, with `createGroup`; it is idempotent, so a second call changes nothing:

```ts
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
```

After that, a mutation can `put` into it, in the same transaction as the app's other writes:

```ts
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
```

A group belongs to the keyring it was created under. Creating it again under another keyring is `invalid_argument`; move it with [`moveGroup`](rotation.md#moving-a-group-to-another-keyring).

## Deleting

`delete` removes one secret and leaves the group and its DEK; `deleteGroup` removes a group's secrets and its wrapped DEK in one mutation:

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

Once the wrapped DEK is gone, nothing encrypted under it (a copied ciphertext, a `sealed` snapshot) can be opened through the component again. **A backup is different**: it still holds the wrapped DEK, so a restored backup opens the group's old values for as long as the key that wrapped it exists. Only retiring that key (the env version, or the KMS key) shreds backups ([Security](security.md#old-keys-and-backups)). A key released before the delete still opens what it was released for: deleting a group doesn't reach a worker that already holds its key. Deleting a user's data for good is `deleteGroup` for each of their groups, and, with a per-tenant KMS key, scheduling the key's deletion ([Tenants](tenants.md#per-tenant-kms-keys)).

Both record an event; [Events](events.md) has the list.
