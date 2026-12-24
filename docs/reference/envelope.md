# Envelope

The functions of `@sayedhfatimi/convex-secrets/envelope`, for code outside Convex: a worker opens a group's values with the key `releaseKey` returned and the records `sealed` returned. The entry imports nothing from `convex` and uses only WebCrypto, so it runs in Bun, Node 20 or later and Deno, on a worker you trust (never in a browser, which a released key must not reach). It also exports `SecretsError`, `ErrorCode`, `ReleasedKey`, `SealedGroup` and `SecretRef` ([Types](types.md)).

## `openSealed`

```ts
export async function openSealed(
  released: ReleasedKey,
  sealed: SealedGroup,
): Promise<Record<string, string>> {
```

Every value of a group, by secret name.

**Parameters:**

- `released` ([`ReleasedKey`](types.md#releasedkey)), required. What `releaseKey` returned.
- `sealed` ([`SealedGroup`](types.md#sealedgroup)), required. What `sealed` returned for the same group.

**Returns:** `Promise<Record<string, string>>`: each secret's value by its name.

**Errors:**

- `integrity`: the key's `dekVersion` isn't the records' (the group's DEK was rotated since the release: release it again), either format version isn't 1, or a ciphertext fails to open (changed, or copied from another row).
- `invalid_argument`: the key isn't standard base64 of 32 bytes.

**Example:**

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

**See also:** [Envelope](../envelope.md), [Releasing keys](../releasing-keys.md).

## `openValue`

```ts
export async function openValue(
  dek: Uint8Array,
  ref: SecretRef,
  ciphertext: string,
): Promise<string> {
```

One value, opened with a group's DEK, for the secret `ref` names.

**Parameters:**

- `dek` (`Uint8Array`), required. The group's DEK, 32 bytes: decode a released key's `dek` from base64 first.
- `ref` ([`SecretRef`](types.md#secretref)), required. The secret's tenant (when it has one), group and name: the associated data its ciphertext is bound to.
- `ciphertext` (`string`), required. The stored ciphertext, standard base64.

**Returns:** `Promise<string>`: the value.

**Errors:**

- `integrity`: the ciphertext was changed, has another format version byte, or was sealed for another tenant, group or name.
- `invalid_argument`: `dek` isn't 32 bytes.

## `sealValue`

```ts
export function sealValue(
  dek: Uint8Array,
  ref: SecretRef,
  plaintext: string,
): Promise<string> {
```

Encrypts a value for the secret `ref` names, as the component does: AES-256-GCM, a fresh random nonce, format version 1. For tests and tools that write what `openValue` reads; the component never stores a ciphertext made outside it.

**Parameters:**

- `dek` (`Uint8Array`), required. A 32-byte DEK.
- `ref` ([`SecretRef`](types.md#secretref)), required. Where the value belongs.
- `plaintext` (`string`), required. The value.

**Returns:** `Promise<string>`: the ciphertext, standard base64 ([Stored format](../format.md#values)).

**Errors:**

- `invalid_argument`: `dek` isn't 32 bytes.

## `FORMAT_VERSION`

```ts
export const FORMAT_VERSION = 1;
```

The stored format's version, the first byte of every ciphertext and wrapped DEK. A reader refuses a version it doesn't know; a new byte layout comes with a new version ([Stored format](../format.md)).
