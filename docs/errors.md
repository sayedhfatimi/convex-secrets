# Errors

Everything the component refuses is a `SecretsError` with a `code`. This page lists every code, what it means and what to do, says what an error carries and what it never carries, and shows how to pass one to a client.

## The codes

| Code                 | Means                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | What to do                                                                                                                                           |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_argument`   | The call can't be served as written: a bad name, a value over 32 KiB, a full group, an undeclared keyring, a malformed `SECRETS_KEKS` entry, a put from an action whose group's data key was rotated (or that was deleted) during it 3 times running, a group that changed under a rotation or move 3 times running, a `rotateGroup`, `moveGroup` or group creation (`createGroup`, a `put` with `keyring`) overlapping a KEK rotation of its keyring (or under a config naming a key that rotation replaced), a `rotateKek` under a config older than the keyring's last rotation. | Fix the call or the config; for a group that kept changing, or a call refused by a KEK rotation, call again (with the current config).               |
| `not_found`          | The group or the secret doesn't exist (`getOrThrow`, `releaseKey`, `rotateGroup`, `moveGroup`, a `put` from an action with no `keyring`). `get` returns a miss instead.                                                                                                                                                                                                                                                                                                                                                                                                             | Create it, or treat it as absent.                                                                                                                    |
| `key_unavailable`    | The key-encryption key is missing: `SECRETS_KEKS` unset, or with no entry for the keyring or the group's version; a KMS key disabled, pending deletion, gone or unusable. The error names the keyring and the version or key ARN.                                                                                                                                                                                                                                                                                                                                                   | Restore the entry or re-enable the key; `check()` counts the affected groups.                                                                        |
| `access_denied`      | KMS refused the credentials or the operation, or found the request unsigned. `causes` lists the likely fixes, most likely first.                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Fix the IAM policy, key policy or credentials ([Check](check.md#when-aws-refuses)).                                                                  |
| `kms_unavailable`    | KMS was throttled, timed out or failed (any 5xx, whatever its code), still after 3 attempts with backoff; or, below HTTP 500, it refused with a quota exceeded or a code the component doesn't map, which is not retried.                                                                                                                                                                                                                                                                                                                                                           | Retry later. A rotation job stops unfinished; call `rotateKek` again to resume it.                                                                   |
| `integrity`          | A ciphertext or a wrapped data key failed to open: it was changed, or copied from another row, tenant, group, keyring or key version, or a KMS keyring's fixed context value changed since it was wrapped ([AWS KMS](aws-kms.md#the-encryption-context)). Also a released key whose DEK version isn't the sealed records'.                                                                                                                                                                                                                                                          | Never retried: treat it as tampering, or a bug in a migration; for a changed fixed context value, change it back. For a released key, release again. |
| `wrong_context`      | The call needs an action: a KMS keyring's group read or written from a query or mutation, or a group created from a mutation.                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Call it from an action ([Reads and writes](reads-and-writes.md)).                                                                                    |
| `release_refused`    | `releaseKey` on a keyring that isn't declared `releasable: true`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Declare it releasable, if releasing is what you mean ([Releasing keys](releasing-keys.md)).                                                          |
| `credentials_failed` | A KMS keyring's credentials callback threw, returned `null`, or returned no usable AWS key: one missing or empty, or a key id, secret or session token holding a control character or starting or ending with whitespace; or a request that couldn't be signed with them. Its own error text is never passed on.                                                                                                                                                                                                                                                                    | Fix the callback, or set the deployment's AWS key.                                                                                                   |

## What an error carries

- `code`, one of the above, and `message`, which says what happened and names where: the tenant, the group, the secret's name and the keyring.
- `keyring`, `tenant`, `group` and `secretName`, when they apply, and `causes` for `access_denied`.
- **Never a value, a key or a credential.** A value's size is named, never its bytes; a malformed `SECRETS_KEKS` entry is named by its position; text from KMS is scrubbed of the call's credentials; your credentials callback's own error text is dropped. Tenant, group and secret names are your data, and do appear: choose them as ids.

The component throws a `ConvexError` whose `data` is the error's fields (the secret's name as `name`); every `Secrets` method turns it back into a `SecretsError`, so `e instanceof SecretsError` and `e.code` work in your functions.

## In a public function

A `SecretsError` is a plain `Error`, not a `ConvexError`, so when one escapes your public function a production client sees only "Server Error" (and a dev deployment shows the message, with your group and secret names). Catch it and throw what the client may see:

```ts
/**
 * What a client sees of a `SecretsError`: its code, as a `ConvexError`. A
 * plain error thrown from a public function reaches a production client as
 * "Server Error", and its message names the group and the secret.
 */
function forClient(e: unknown): never {
  if (e instanceof SecretsError) throw new ConvexError({ code: e.code });
  throw e;
}
```

```ts
/**
 * Whether the caller's saved key for `service` can be read now: `not_found`,
 * `access_denied` and the rest reach the client as their code.
 */
export const canReadMyKey = action({
  args: { service: v.string() },
  returns: v.boolean(),
  handler: async (ctx, { service }): Promise<boolean> => {
    const identity = await ctx.auth.getUserIdentity();
    if (identity === null) throw new ConvexError("not signed in");
    const group = `user:${identity.subject}`;
    try {
      await secretsFor().getOrThrow(ctx, { group, name: service });
      return true;
    } catch (e) {
      return forClient(e);
    }
  },
});
```

Map only what the user can act on (`not_found`: "no key saved"); log or alert on the rest (`key_unavailable`, `access_denied`, `integrity` are your operators' problem, not the user's).
