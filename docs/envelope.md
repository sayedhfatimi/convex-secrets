# Envelope

`@sayedhfatimi/convex-secrets/envelope` opens the component's ciphertexts outside Convex, given a group's data key (DEK). It imports nothing from `convex` and uses only WebCrypto, so a worker can install this package and use the entry in Bun, Node 20 or later or Deno, with no Convex client at all. It is for servers you trust, never a browser: a released key must not reach one.

## What it exports

- [`openSealed(released, sealed)`](reference/envelope.md#opensealed): every value of a group, by name, from what `releaseKey` and `sealed` returned.
- [`openValue(dek, ref, ciphertext)`](reference/envelope.md#openvalue): one value, given the DEK's bytes and where the value belongs.
- [`sealValue(dek, ref, plaintext)`](reference/envelope.md#sealvalue): encrypts as the component does, for tests and tools.
- [`FORMAT_VERSION`](reference/envelope.md#format_version), [`SecretsError`](reference/types.md#secretserror) and the types `ReleasedKey`, `SealedGroup`, `SecretRef` and `ErrorCode`.

## Opening a group on a worker

The worker receives the released key and the sealed records from your app (over HTTPS, with a credential only it holds) and opens them in memory:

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

`openSealed` refuses, with `integrity`:

- a key whose `dekVersion` isn't the records' (the group's DEK was rotated between the release and the read: release again);
- a format version other than 1;
- any ciphertext that fails to open: changed, or copied from another row, since each is bound to its tenant, group and name.

Keep the values in memory only, for as long as the job needs them, and never log them or the key.

## The format is stable

The bytes the envelope reads are fixed by [Stored format](format.md) and its test vectors, which the package's tests check on every run. A change to any byte needs a new format version; a reader refuses a version it doesn't know. A worker can so stay on an older release of this package while the app upgrades, as long as the format version is unchanged.
