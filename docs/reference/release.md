# Releasing keys

The two methods a worker outside Convex needs: `releaseKey` hands your app a group's data key (DEK), and `sealed` returns the group's ciphertexts, which the worker opens with [`openSealed`](envelope.md#opensealed). A released key leaves the component's protection, so only a keyring declared `releasable: true` allows it, and every release is recorded.

## `releaseKey`

```ts
releaseKey(ctx: ActionCtx, args: GroupRef & { purpose: string }): Promise<ReleasedKey>;
```

The group's DEK, unwrapped, for a worker your app trusts. It needs an action `ctx`.

**Parameters:**

- `ctx` (`ActionCtx`), required.
- `args` (`GroupRef & { purpose: string }`), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.
  - `purpose` (`string`), required. Why the key is released, such as `worker` or `bot:<id>`: 1 to 128 printable characters, under the same rules as names ([Names and limits](../groups-and-secrets.md#names-and-limits)), recorded on the event. Plain text, like every event field.

**Returns:** `Promise<ReleasedKey>`: `{ dek, dekVersion, formatVersion }`, the DEK as standard base64 of 32 bytes ([`ReleasedKey`](types.md#releasedkey)).

**Errors:**

- `release_refused`: the group's keyring isn't declared `releasable: true`.
- `not_found`: the group doesn't exist.
- `invalid_argument`: a bad name or purpose.
- `key_unavailable`, `integrity`, `access_denied`, `kms_unavailable`, `credentials_failed`: the DEK couldn't be unwrapped, as in [Errors](../errors.md).

**Behaviour:**

- For a KMS keyring, the credentials callback is asked with purpose `release` (not `unwrap`), so it can refuse releases it doesn't expect.
- Records a `key_released` event with the purpose once the key is unwrapped.
- The key opens the group's values for as long as its `dekVersion` is the group's. A KEK rotation or a move keeps it valid; [`rotateGroup`](rotation.md#rotategroup) makes a new DEK, after which `openSealed` refuses the old key with `integrity`.
- Send the key to the worker over an authenticated channel (HTTPS and the worker's own credential), never in a boot script or user data, and never to a browser.

**Example:**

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

**See also:** [Releasing keys](../releasing-keys.md), [Security](../security.md).

## `sealed`

```ts
sealed(ctx: QueryCtx | MutationCtx | ActionCtx, args: GroupRef): Promise<SealedGroup | null>;
```

The group's ciphertexts, by name, with its DEK version and format version: what `openSealed` needs besides the key. Never plaintext. Any `ctx`, any keyring: nothing is decrypted.

**Parameters:**

- `ctx` (`QueryCtx | MutationCtx | ActionCtx`), required.
- `args` ([`GroupRef`](types.md#groupref)), required:
  - `tenant` (`string`), optional. The group's tenant.
  - `group` (`string`), required. The group's name.

**Returns:** `Promise<SealedGroup | null>`: the [`SealedGroup`](types.md#sealedgroup), or `null` for a group that doesn't exist.

**Errors:**

- `invalid_argument`: a bad tenant or group name.

**Behaviour:**

- From a query it is reactive: a worker subscribed to your app's own authorised query that returns it sees new and changed values as they land, and a new `dekVersion` when the group's DEK is rotated.
- It doesn't need `releasable`, since ciphertexts are useless without the key; still expose it only to the worker.

**See also:** [Releasing keys](../releasing-keys.md), [Stored format](../format.md#released-keys).
