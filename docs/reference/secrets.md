# Groups and secrets

The methods that make groups and store, read, list and delete secrets. Every method here is on `Secrets`; construct it as described in [Secrets client](secrets-client.md#secrets). Types are in [Types](types.md). A group holds one data key (DEK) and at most 100 secrets; a secret holds one string value of at most 32 KiB.

## `createGroup`

```ts
createGroup(ctx: ActionCtx, args: GroupRef & { keyring: KeyringName }): Promise<{ created: boolean; dekVersion: number }>;
```

Makes a group under `keyring`: a new DEK, generated in this action (by WebCrypto for an env keyring, by KMS `GenerateDataKey` for a KMS keyring), wrapped by the keyring's key and stored. It needs an action `ctx`.

**Parameters:**

- `ctx` (`ActionCtx`), required.
- `args` (`GroupRef & { keyring: KeyringName }`), required:
  - `tenant` (`string`), optional. The group's tenant; leave it out in a single-tenant app.
  - `group` (`string`), required. The group's name, 1 to 128 printable characters, chosen by your app (`user:<id>`, `instance`).
  - `keyring` (`string`), required. A declared keyring.

**Returns:** `Promise<{ created: boolean; dekVersion: number }>`: `created` is `false` when the group already existed under the same keyring, which is left unchanged; `dekVersion` is the group's current DEK version (1 for a new group).

**Errors:**

- `invalid_argument`: a bad tenant or group name, an undeclared keyring, or the group already exists under another keyring. Also, with nothing created, when the new group could land under a key a KEK rotation replaced: a `rotateKek` job of the keyring started or resumed while the call ran, or the call's config declares the keyring with a key the latest job replaced. Call again (with the current config) ([Rotation](../rotation.md#rotating-a-keyrings-kek)).
- `key_unavailable`: the keyring's key is missing (an env keyring with no entry in `SECRETS_KEKS`), or KMS reports the key disabled, pending deletion or gone.
- `access_denied`, `kms_unavailable`, `credentials_failed`: KMS keyrings, as in [Errors](../errors.md).

**Behaviour:**

- Idempotent, so it is safe to call before every first put. A `put` from an action with `keyring` creates the group itself; `createGroup` is for when later puts come from mutations, which can't make a DEK.
- For a KMS keyring, the credentials callback is asked with purpose `generate`; a `keyArn` it returns (a tenant's own key) is used instead of the keyring's `keyId`. The ARN KMS answers with is stored with the group and pins every later unwrap.
- Records a `group_created` event when it creates.

**Example:**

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

**See also:** [Groups and secrets](../groups-and-secrets.md), [Reads and writes](../reads-and-writes.md).

## `put`

```ts
put(ctx: MutationCtx | ActionCtx, args: SecretRef & { value: string; hint?: HintSpec; keyring?: KeyringName }): Promise<void>;
```

Stores a value, replacing any earlier one of the same name. From a mutation the group must exist and be on an env keyring; from an action, `keyring` creates the group when it is missing.

**Parameters:**

- `ctx` (`MutationCtx | ActionCtx`), required.
- `args` (`SecretRef & { value: string; hint?: HintSpec; keyring?: KeyringName }`), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.
  - `name` (`string`), required. The secret's name, 1 to 128 printable characters (`openai`, `bybit-key`).
  - `value` (`string`), required. The value, at most 32 KiB of UTF-8.
  - `hint` ([`HintSpec`](types.md#hintspec)), default `"none"`. A plain-text hint stored beside the value, for display: `"last4"` keeps the last 4 characters (`••••abcd`), `"first8"` the first 8 (`sk-live-••••`), `{ text }` your own (at most 64 characters). A value too short to keep 4 characters hidden gets `••••` alone.
  - `keyring` (`string`), optional. The keyring to create the group under when it doesn't exist, from an action. When the group exists, it must be the group's keyring.

**Returns:** `Promise<void>`.

**Errors:**

- `invalid_argument`: a bad name, a value over 32 KiB, a hint over 64 characters, a `keyring` other than the existing group's, a group already holding 100 secrets (for a new name), or, from an action, a group whose DEK was rotated (or that was deleted) during the put 3 times running. From an action with `keyring`, also a group it would create while a `rotateKek` job of the keyring started or resumed after the put began, or under a config declaring the keyring with a key the latest job replaced: nothing is stored; call again (with the current config).
- `wrong_context`: from a mutation, the group doesn't exist (creating it needs an action), or the group is on a KMS keyring.
- `not_found`: from an action, the group doesn't exist and no `keyring` was given.
- `key_unavailable`, `integrity`, `access_denied`, `kms_unavailable`, `credentials_failed`: the group's DEK couldn't be unwrapped, as in [Errors](../errors.md).

**Behaviour:**

- The value is encrypted with AES-256-GCM under the group's DEK with a fresh nonce, bound to its tenant, group and name ([Stored format](../format.md)). The plaintext is never stored, logged or put in an error.
- The hint is stored in plain text. Choose it knowing that: never more of a value than a user would show on a settings page.
- From an action, the value is encrypted first, then stored only if the group's DEK is still the one it was encrypted under; a DEK rotation meanwhile makes it read the group and encrypt again. Puts and deletes of other secrets, moves and KEK rotations meanwhile leave the DEK as it was, so they never hold a put up.
- Records a `put` event.

**Example:**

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

**See also:** [Groups and secrets](../groups-and-secrets.md#hints), [Reads and writes](../reads-and-writes.md).

## `get`

```ts
get(ctx: QueryCtx | MutationCtx | ActionCtx, args: SecretRef): Promise<GetResult>;
```

A secret's value, or a typed miss. Any `ctx` for an env keyring's group; an action's for a KMS keyring's.

**Parameters:**

- `ctx` (`QueryCtx | MutationCtx | ActionCtx`), required.
- `args` ([`SecretRef`](types.md#secretref)), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.
  - `name` (`string`), required. The secret's name.

**Returns:** `Promise<GetResult>`: `{ ok: true, value, updatedAt }`, or `{ ok: false, reason: "not_found" }` when the group or the secret doesn't exist ([`GetResult`](types.md#getresult)).

**Errors:**

- `wrong_context`: from a query or mutation, the group is on a KMS keyring.
- `integrity`: the ciphertext or the wrapped DEK was changed, or copied from another row.
- `key_unavailable`, `access_denied`, `kms_unavailable`, `credentials_failed`: as in [Errors](../errors.md).

**Behaviour:**

- The value is returned to your function. What happens to it next is your app's: use it on the server and never return it to a client.
- A read is not an event: a query can't write ([Events](../events.md)).
- From an action on a KMS keyring, each call is one KMS `Decrypt`.

**See also:** [Reads and writes](../reads-and-writes.md).

## `getOrThrow`

```ts
getOrThrow(ctx: QueryCtx | MutationCtx | ActionCtx, args: SecretRef): Promise<string>;
```

`get`, with the miss thrown: the value, or `not_found`.

**Parameters:**

- `ctx` (`QueryCtx | MutationCtx | ActionCtx`), required.
- `args` ([`SecretRef`](types.md#secretref)), required. As for [`get`](#get).

**Returns:** `Promise<string>`: the value.

**Errors:**

- `not_found`: the group or the secret doesn't exist. The error names the tenant, group and secret, never a value.

It also throws everything [`get`](#get) throws.

## `list`

```ts
list(ctx: QueryCtx | MutationCtx | ActionCtx, args: GroupRef): Promise<ListedSecret[]>;
```

A group's secrets: names, hints and times, never values. Any `ctx`, any keyring: nothing is decrypted.

**Parameters:**

- `ctx` (`QueryCtx | MutationCtx | ActionCtx`), required.
- `args` ([`GroupRef`](types.md#groupref)), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.

**Returns:** `Promise<ListedSecret[]>`: one [`ListedSecret`](types.md#listedsecret) per secret, `[]` for a group that doesn't exist.

**Errors:**

- `invalid_argument`: a bad tenant or group name.

## `delete`

```ts
delete(ctx: MutationCtx | ActionCtx, args: SecretRef): Promise<boolean>;
```

Deletes one secret. Any keyring: nothing is decrypted.

**Parameters:**

- `ctx` (`MutationCtx | ActionCtx`), required.
- `args` ([`SecretRef`](types.md#secretref)), required. As for [`get`](#get).

**Returns:** `Promise<boolean>`: `false` when there was no such secret.

**Errors:**

- `invalid_argument`: a bad name.

**Behaviour:**

- Records a `delete` event when it deletes. The group and its DEK stay, even with no secrets left.

## `deleteGroup`

```ts
deleteGroup(ctx: MutationCtx | ActionCtx, args: GroupRef): Promise<boolean>;
```

Deletes a group's secrets and its wrapped DEK in one mutation.

**Parameters:**

- `ctx` (`MutationCtx | ActionCtx`), required.
- `args` ([`GroupRef`](types.md#groupref)), required. As for [`list`](#list).

**Returns:** `Promise<boolean>`: `false` when there was no such group.

**Errors:**

- `invalid_argument`: a bad name.

**Behaviour:**

- With the wrapped DEK gone, nothing copied elsewhere under that DEK (a backup row, a `sealed` snapshot) can be opened through the component again. A key released earlier still opens what it was released for.
- Records a `group_deleted` event.

**See also:** [Groups and secrets](../groups-and-secrets.md#deleting).
