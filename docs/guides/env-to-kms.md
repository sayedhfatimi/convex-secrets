# From env keys to AWS KMS

This guide starts an app on an env keyring alone, with no cloud account, and later moves its groups to AWS KMS without downtime and without touching a value. The same steps move groups between two KMS keys, or rename a keyring.

## Start with an env keyring

Declare one env keyring and set its key ([Env keys](../env-keys.md)). Groups are made in actions; a group made ahead takes puts from mutations:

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

## Add the KMS keyring beside it

1. Create a symmetric KMS key, keep its key policy's statement that enables IAM policies, and give the component an IAM user or role with the [least-privilege policy](../aws-kms.md#a-least-privilege-iam-policy), including `kms:Encrypt` for the move.
2. Declare the KMS keyring **beside** the env one, which stays declared while any group is under it. The example declares `users` only when `EXAMPLE_KMS_KEY_ID` is set:

```ts
export function secretsFor(): Secrets {
  const keyrings: Record<string, KeyringDecl> = { app: { kek: "env" } };
  const keyId = process.env.EXAMPLE_KMS_KEY_ID;
  if (keyId) {
    keyrings.users = {
      kek: "aws-kms",
      keyId,
      credentials: { query: internal.credentials.aws },
      releasable: true,
    };
  }
  return new Secrets(components.secrets, {
    keyrings,
  });
}
```

3. Run `check()` and read each step: the KMS keyring must report a passing round trip before anything moves ([Check](../check.md)).

## Move the groups

`moveGroup` unwraps each group's data key under the env keyring and wraps it with KMS. The values and the data key are unchanged, so the group reads throughout, and a key released before still works:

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

Move one group, check it reads from an action, then the rest, one call per group. A failed move changed nothing: call it again.

A move keeps each group's data key. A backup taken before the move holds it wrapped under the env key, so as long as that env key exists, the backup opens the moved groups' current values. Once every group has moved, run [`rotateGroup`](../rotation.md#rotating-a-groups-dek) for each (a new data key under KMS, values re-encrypted; keys released before stop working), then retire the env key ([Security](../security.md#old-keys-and-backups)).

## What changes for your code

- **Reads move to actions.** A KMS keyring's group can't be read from a query or a mutation: those calls now fail with `wrong_context` ([Reads and writes](../reads-and-writes.md)). Move every read of a moved group into an action first, or keep query-time secrets (a webhook signing secret, a key convex-objects signs with) on the env keyring.
- **Puts move to actions** too, for the same reason.
- `list`, `delete` and `deleteGroup` work as before.

## Retire the env keyring

When every group your app kept under the env keyring has moved (your app knows its groups by name, and each move records a `group_moved` event), and each has been given a new data key with `rotateGroup`, drop the keyring's declaration and its `SECRETS_KEKS` entries. Retiring the key is what stops old backups from opening anything; keep a copy only until you are sure no group is still under it (one found later needs it to move), then destroy it.
