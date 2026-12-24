# Rotation

The methods that change keys: `rotateKek` re-wraps every group of a keyring under its current key-encryption key (KEK) as a job, `job` reports the job, `rotateGroup` gives one group a new data key (DEK), and `moveGroup` moves one group to another keyring. None of them changes a value.

## `rotateKek`

```ts
rotateKek(ctx: MutationCtx | ActionCtx, args: { keyring: KeyringName }): Promise<{ jobId: string }>;
```

Starts re-wrapping every group of `keyring` under the key new wraps use now: an env keyring's highest version in `SECRETS_KEKS`, or a KMS keyring's current `keyId` (or a tenant's own key from the credentials callback). Each DEK is unchanged. It runs as a job on the scheduler and returns at once.

**Parameters:**

- `ctx` (`MutationCtx | ActionCtx`), required.
- `args` (`{ keyring: KeyringName }`), required:
  - `keyring` (`string`), required. A declared keyring.

**Returns:** `Promise<{ jobId: string }>`: the job's id, for [`job`](#job).

**Errors:**

- `invalid_argument`: the keyring isn't declared; or the call's config is older than the keyring's last rotation: it declares the keyring with another key than the keyring's latest job (kind and KMS `keyId`), one the deployment had seen before that job took its config. Nothing changed: call again with the current config.

**Behaviour:**

- A keyring has at most one unfinished job. Calling `rotateKek` while one exists resumes it and returns its id, so a job that stopped on an outage is resumed by calling again. A resume starts the job over from its first page under this call's config, its error cleared and its counts reset: groups already on the target are skipped, so a target changed since the job stopped reaches every group. A page still running from before the resume stops at its next write. So resume only after the job wrote an `error` or stopped making progress (not on a schedule, which rescans the keyring each time), and read `job` first: the resume resets `done`, `unavailable` and `unavailableCount`.
- It refuses a stale config, rather than move every group back under a key the latest job moved them off: the same key check as [`rotateGroup`](#rotategroup)'s second condition. A key never seen before is a newer config, and goes ahead.
- Each page re-wraps at most 100 groups, one page at a time. A group already under the target key is skipped; a group it can't reach (its key version missing from `SECRETS_KEKS`, its KMS key disabled) is listed in the job's `unavailable` with the reason, never skipped silently, and the job goes on.
- A failure of a whole page (KMS unavailable, a config error) writes the job's `error` and leaves it unfinished.
- KMS: a group whose key shares the target's region and account is moved by `ReEncrypt`, so the DEK never leaves KMS; any other by `Decrypt` under its stored key and `Encrypt` under the target. The credentials callback is asked with purpose `rewrap`, and with `wrap` for an `Encrypt`.
- Records a `kek_rotated` event per group re-wrapped.

**Example:**

```ts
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
```

**See also:** [Rotation](../rotation.md#rotating-a-keyrings-kek).

## `job`

```ts
job(ctx: QueryCtx | MutationCtx | ActionCtx, args: { jobId: string }): Promise<JobStatus | null>;
```

A rotation job's progress. Any `ctx`; from a query it is reactive.

**Parameters:**

- `ctx` (`QueryCtx | MutationCtx | ActionCtx`), required.
- `args` (`{ jobId: string }`), required:
  - `jobId` (`string`), required. What `rotateKek` returned.

**Returns:** `Promise<JobStatus | null>`: the [`JobStatus`](types.md#jobstatus), or `null` for an id that names no job. `done` counts groups re-wrapped or already on target; `unavailable` lists the first 50 groups the job couldn't reach and `unavailableCount` counts them all; a resume resets all three, and they count from its first page; `finished` is true once every page ran.

**Example:**

```ts
/** A rotation job's progress: groups done, groups it could not reach, finished. */
export const rotation = internalQuery({
  args: { jobId: v.string() },
  handler: async (ctx, { jobId }): Promise<JobStatus | null> => {
    return await secretsFor().job(ctx, { jobId });
  },
});
```

## `rotateGroup`

```ts
rotateGroup(ctx: ActionCtx, args: GroupRef): Promise<{ dekVersion: number }>;
```

Gives one group a new DEK: made by its keyring under the key new wraps use, every secret re-encrypted under it, and all swapped in one mutation that bumps `dekVersion`. It needs an action `ctx`.

**Parameters:**

- `ctx` (`ActionCtx`), required.
- `args` ([`GroupRef`](types.md#groupref)), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.

**Returns:** `Promise<{ dekVersion: number }>`: the group's new DEK version.

**Errors:**

- `not_found`: the group doesn't exist.
- `invalid_argument`: a bad name; the group changed (a put or delete landed) 3 times while it was being rotated; a `rotateKek` job of the keyring started or resumed while it ran; or the call's config declares the keyring with a key that job replaced. Nothing changed: call it again (with the current config).
- `key_unavailable`, `integrity`, `access_denied`, `kms_unavailable`, `credentials_failed`: as in [Errors](../errors.md).

**Behaviour:**

- A key released before the rotation no longer opens the group's values: `openSealed` refuses it with `integrity`, and the worker needs a new release. That is how to cut a worker whose key leaked off from future values; the leaked values themselves must still be changed at their source.
- A failed rotation changed nothing; call it again.
- It refuses to put a group back under a key a KEK rotation moved it off, within limits. Its swap reads the keyring's latest `rotateKek` job and refuses when that job started or resumed once the call had begun (any keyring kind, any config), or when the call's config declares the keyring with another key than the job's config (kind and KMS `keyId`; credentials handles don't count, and env declarations name no key) and the deployment had seen the call's key before the job took its config. A key never seen before goes ahead. A group's creation (`put` with `keyring`, `createGroup`) is checked the same way. Limits: a tenant's own key from the credentials callback isn't in the config, so only the first condition covers it. A key a rotation replaced can't be returned to on that keyring: once a job moved it from key A to B, every `rotateKek`, `rotateGroup`, `moveGroup` into it and group creation (including a `put` that creates its group) under a config declaring A again is refused, at any later time; reads, releases and puts to existing groups still work. To leave B, use a new key, or a new keyring and `moveGroup`. A second `rotateKek` stays the confirmation ([Rotation](../rotation.md#rotating-a-keyrings-kek)).
- Records a `dek_rotated` event.

**See also:** [Rotation](../rotation.md#rotating-a-groups-dek).

## `moveGroup`

```ts
moveGroup(ctx: ActionCtx, args: GroupRef & { to: KeyringName }): Promise<void>;
```

Moves a group to keyring `to`: its DEK is unwrapped under its own keyring and wrapped by `to`, under the key `to`'s new wraps use for the group's tenant. The DEK and the values are unchanged. It needs an action `ctx`.

**Parameters:**

- `ctx` (`ActionCtx`), required.
- `args` (`GroupRef & { to: KeyringName }`), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.
  - `to` (`string`), required. A declared keyring other than the group's.

**Returns:** `Promise<void>`.

**Errors:**

- `not_found`: the group doesn't exist.
- `invalid_argument`: a bad name, an undeclared keyring, the group is already under `to`, it changed 3 times during the move, a `rotateKek` job of `to` started or resumed while it ran, or the call's config declares `to` with a key that job replaced. Nothing changed: call it again (with the current config).
- `key_unavailable`, `integrity`, `access_denied`, `kms_unavailable`, `credentials_failed`: as in [Errors](../errors.md), from either keyring.

**Behaviour:**

- Both keyrings stay declared during the move, each with its own credentials callback, so a move between KMS keys in different AWS accounts needs no cross-account key policy.
- A key released before the move still opens the group's values.
- It refuses to wrap under a key a KEK rotation of `to` moved `to`'s groups off: the same check as [`rotateGroup`](#rotategroup)'s, on `to`, with the same limits.
- Records a `group_moved` event naming the new keyring.

**Example:**

```ts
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
```

**See also:** [Rotation](../rotation.md#moving-a-group-to-another-keyring).
