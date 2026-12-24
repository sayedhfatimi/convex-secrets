# Types

Every exported type not documented with the method that takes it, and the error type. All are exported from `@sayedhfatimi/convex-secrets`; `SecretsError`, `ErrorCode`, `ReleasedKey`, `SealedGroup` and `SecretRef` are also exported from `@sayedhfatimi/convex-secrets/envelope`.

## Names

### `KeyringName`

```ts
/** `/^[a-z][a-z0-9-]{0,31}$/`. */
```

A keyring's name: 1 to 32 lower-case letters, digits and hyphens, starting with a letter. Permanent: it is bound into every wrapped data key ([Keyrings](../keyrings.md)).

### `KeyringKind`

```ts
/** What holds a keyring's key-encryption key. */
```

What holds a keyring's key-encryption key: the `SECRETS_KEKS` environment variable, or AWS KMS.

### `Tenant`

```ts
/** 1–128 printable characters, no control characters; absent = single-tenant. */
```

A tenant: 1 to 128 printable characters, no control characters ([Names and limits](../groups-and-secrets.md#names-and-limits): no bidi controls or zero-width characters either). Leave it out everywhere in a single-tenant app ([Tenants](../tenants.md)).

### `GroupName`

```ts
/** 1–128 printable characters, no control characters; app-chosen, e.g. `"user:abc"`. */
```

A group's name, chosen by your app: 1 to 128 printable characters, no control characters ([Names and limits](../groups-and-secrets.md#names-and-limits): no bidi controls or zero-width characters either).

### `SecretName`

```ts
/** 1–128 printable characters, no control characters. */
```

A secret's name within its group: 1 to 128 printable characters, no control characters ([Names and limits](../groups-and-secrets.md#names-and-limits): no bidi controls or zero-width characters either).

### `SecretRef`

```ts
export type SecretRef = { tenant?: Tenant; group: GroupName; name: SecretName };
```

Where a secret lives. A value's ciphertext is bound to all three, so it opens only here.

### `GroupRef`

```ts
export type GroupRef = { tenant?: Tenant; group: GroupName };
```

Where a group lives. A group is unique by tenant and name; the same group name under two tenants is two groups.

## Values and lists

### `HintSpec`

```ts
/** How a secret's hint is made: `text` is at most 64 characters. Default `"none"`. */
```

How `put` makes a secret's plain-text hint: none, the last 4 characters (`••••abcd`), the first 8 (`sk-live-••••`), or your own text. A value shorter than 8 characters (for `last4`) or 12 (for `first8`) gets `••••` alone, so at least 4 characters stay hidden ([Groups and secrets](../groups-and-secrets.md#hints)).

### `GetResult`

```ts
export type GetResult =
  | { ok: true; value: string; updatedAt: number }
  | { ok: false; reason: "not_found" };
```

What `get` returns: the value and when it was last put, or a miss.

### `ListedSecret`

```ts
export type ListedSecret = {
  name: SecretName;
  hint?: string;
  createdAt: number;
  updatedAt: number;
};
```

One secret as `list` returns it: its name, hint and times, never its value.

## Releasing

### `SealedGroup`

```ts
/** A group's ciphertexts, for a worker holding its released DEK. Never plaintext. */
export type SealedGroup = {
  tenant?: Tenant;
  group: GroupName;
  formatVersion: 1;
  dekVersion: number;
  secrets: { name: SecretName; ciphertext: string; updatedAt: number }[];
};
```

What `sealed` returns: the group's ciphertexts, standard base64, by name, with the DEK version they are encrypted under and the format version. Opened by [`openSealed`](envelope.md#opensealed).

### `ReleasedKey`

```ts
export type ReleasedKey = {
  /** Base64, 32 bytes. */
  dek: string;
  dekVersion: number;
  formatVersion: 1;
};
```

What `releaseKey` returns: the group's DEK as standard base64 of 32 bytes, its version, and the format version. Treat it as the secrets themselves.

## Rotation

### `JobStatus`

```ts
export type JobStatus = {
  id: string;
  kind: "rotateKek";
  keyring: string;
  done: number;
  /** The first `MAX_UNAVAILABLE_LISTED`. */
  unavailable: UnavailableGroup[];
  unavailableCount: number;
  error?: string;
  finished: boolean;
  startedAt: number;
  finishedAt?: number;
};
```

A KEK rotation job's progress, from [`job`](rotation.md#job): `done` groups re-wrapped or already on target; the first 50 groups it could not reach in `unavailable`, with `unavailableCount` counting all; `error` when a page failed as a whole (resume with `rotateKek`); `finished` once every page ran. A resume starts the job over and resets `done`, `unavailable` and `unavailableCount`, which count from its first page again: read them before resuming.

### `UnavailableGroup`

```ts
/** A group a job could not reach, and why (identifiers only). */
export type UnavailableGroup = {
  tenant?: string;
  group: string;
  reason: string;
};
```

A group a rotation job could not reach, and the reason: the error's code and message, identifiers only.

## Check and events

### `CheckReport`

```ts
export type CheckReport = {
  keyring: string;
  kind: KeyringKind;
  ok: boolean;
  latencyMs?: number;
  steps: CheckStep[];
  versions?: number[];
  groupsNeedingMissingVersions?: number;
  causes?: string[];
}[];
```

What `check` returns: one report per keyring ([`check`](check-and-events.md#check)).

### `CheckStep`

```ts
export type CheckStep = { step: string; ok: boolean; detail?: string };
```

One step of a keyring's check. A failed step's `detail` is the error's code and message, scrubbed of credentials.

### `EventsPage`

```ts
export type EventsPage = {
  page: SecretsEvent[];
  cursor: string;
  isDone: boolean;
};
```

One page of events, newest first, from [`events`](check-and-events.md#events). Pass `cursor` back for the next page while `isDone` is false.

### `SecretsEvent`

```ts
export type SecretsEvent = {
  at: number;
  kind: SecretsEventKind;
  tenant?: string;
  group?: string;
  name?: string;
  keyring?: string;
  purpose?: string;
};
```

One event: when, what, and where (tenant, group, secret name, keyring), and a release's purpose. Never a value or a key ([Events](../events.md)).

### `SecretsEventKind`

```ts
export type SecretsEventKind =
  | "put"
  | "delete"
  | "group_created"
  | "group_deleted"
  | "kek_rotated"
  | "dek_rotated"
  | "group_moved"
  | "key_released"
  | "check";
```

What an event records: a put or delete, a group created or deleted, a group re-wrapped by KEK rotation (`kek_rotated`), given a new DEK (`dek_rotated`) or moved, a key released, a keyring checked.

## Credentials

### `CredentialsArgs`

```ts
/** What the app's credentials callback receives (`credentialsArgs` validates it). */
export type CredentialsArgs = {
  keyring: KeyringName;
  tenant?: Tenant;
  purpose: Purpose;
  keyArn: string;
};
```

What the component calls a KMS keyring's credentials callback with. Validate it with [`credentialsArgs`](hooks.md#credentialsargs).

**Fields:**

- `keyring` (`string`), required. The keyring the call is for.
- `tenant` (`string`), optional. The group's tenant, when it has one.
- `purpose` ([`Purpose`](hooks.md#purpose)), required. Why the component is asking.
- `keyArn` (`string`), required. The KMS key ARN the call is about: the keyring's `keyId` for new wraps, the ARN stored with the group for unwraps, the target for a rotation.

## Errors

### `SecretsError`

```ts
/** The one error type of this package; `code` says which. */
export class SecretsError extends Error {
  override readonly name = "SecretsError";
  readonly code: ErrorCode;
  // `declare`: no own property unless given (a class field would define it).
  declare readonly keyring?: string;
  declare readonly tenant?: string;
  declare readonly group?: string;
  declare readonly secretName?: string;
  declare readonly causes?: string[];
```

The package's one error type. `code` says which ([`ErrorCode`](#errorcode)); `keyring`, `tenant`, `group` and `secretName` say where, when they apply; `causes` lists ranked likely fixes for an `access_denied`. The message names identifiers only, never a value, a key or a credential.

**Behaviour:**

- The component throws it as a `ConvexError` whose `data` is [`SecretsErrorData`](#secretserrordata); every `Secrets` method turns that back into a `SecretsError`, so `e instanceof SecretsError` and `e.code` work in your functions.
- Thrown from your public function, it is not a `ConvexError`, so a production client sees only "Server Error". Catch it and throw your own `ConvexError` with what the client may see ([Errors](../errors.md#in-a-public-function)).

### `SecretsErrorFields`

```ts
/**
 * What an error may name besides its code and message: identifiers only,
 * never a value, a key or a credential.
 */
export type SecretsErrorFields = {
  keyring?: string;
  tenant?: string;
  group?: string;
  /** The secret's name (`name` in `SecretsErrorData`). */
  secretName?: string;
  /** Ranked likely fixes, most likely first (`access_denied` only). */
  causes?: string[];
};
```

The fields a `SecretsError` may carry besides its code and message.

### `SecretsErrorData`

```ts
/** A `SecretsError` as the component throws it: `ConvexError` data. */
export type SecretsErrorData = {
  code: ErrorCode;
  message: string;
  keyring?: string;
  tenant?: string;
  group?: string;
  name?: string;
  causes?: string[];
};
```

A `SecretsError` as `ConvexError` data, as it crosses a function boundary. The secret's name is `name` here and `secretName` on the error.

### `ErrorCode`

```ts
/** Every code a `SecretsError` carries. */
export const ERROR_CODES = [
  "invalid_argument",
  "not_found",
  "key_unavailable",
  "access_denied",
  "kms_unavailable",
  "integrity",
  "wrong_context",
  "release_refused",
  "credentials_failed",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];
```

Every code a `SecretsError` carries. What each means and what to do is in [Errors](../errors.md).
