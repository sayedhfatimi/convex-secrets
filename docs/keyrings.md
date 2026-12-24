# Keyrings

A keyring is a key-encryption key (KEK) holder plus its rules. Every group is created under one keyring, and its data key (DEK) is wrapped by that keyring's KEK. Your app names its keyrings in code, in the `Secrets` options, and a deployment may use both kinds at once.

## Two kinds

| Kind      | The KEK is                                          | Reads from                  | Puts from                                      |
| --------- | --------------------------------------------------- | --------------------------- | ---------------------------------------------- |
| `env`     | 32 bytes in the `SECRETS_KEKS` environment variable | queries, mutations, actions | mutations (into an existing group) and actions |
| `aws-kms` | an AWS KMS key, which never leaves AWS              | actions only                | actions only                                   |

Both kinds store the same thing: each value AES-256-GCM encrypted under its group's DEK, and the DEK wrapped by the KEK. They differ only in who holds the KEK, and so in where a group can be read ([Reads and writes](reads-and-writes.md)):

- **An env keyring** is for secrets your app reads at query or mutation time (a webhook signing secret checked in a query, a storage key a link is signed with), and for self-hosted deployments with no cloud account. Anyone who can read the deployment's environment holds its KEK.
- **A KMS keyring** is for secrets whose key should never leave a key service (users' API keys, exchange keys), where an IAM policy decides which credentials can unwrap which group, and CloudTrail records each use. It needs an action for every read and write, since KMS is a network call.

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

## Names are permanent

A keyring's name is 1 to 32 lower-case letters, digits and hyphens, starting with a letter. It is bound into every wrapped DEK under it: into the associated data of an env keyring's wrapped DEK, and into the encryption context of every KMS call (`cs:keyring`). So **a keyring can't be renamed**: a group wrapped under `users` can only be unwrapped as `users`. To rename one, declare the new name beside the old and move each group with [`moveGroup`](rotation.md#moving-a-group-to-another-keyring), then drop the old declaration once no group is under it.

Keep every keyring that holds a group declared. A group whose keyring the options don't declare can't be read, and `check()` can only check what is declared.

## Releasable keyrings

A keyring declared `releasable: true` lets `releaseKey` hand a group's DEK to your app, for a worker outside Convex ([Releasing keys](releasing-keys.md)). It is off by default, under a name that is obvious in review, and every release records an event. Keep releasable groups on a keyring of their own, so the keys that can never leave stay on one that can't.

## Which keyring for which secret

- A secret read by a query or a mutation: an env keyring.
- A secret a convex-objects `credentials` query reads to sign links: an env keyring ([With the sibling components](with-sibling-components.md)).
- A user's or a customer's key, used from actions: a KMS keyring.
- A key a worker outside Convex needs: a KMS keyring with `releasable: true`.
- One key per tenant, so deleting a tenant's key shreds its data: a KMS keyring whose credentials callback returns the tenant's own `keyArn` ([Tenants](tenants.md#per-tenant-kms-keys)).

A group can move between keyrings later, either way, without changing its values ([Rotation](rotation.md#moving-a-group-to-another-keyring)).
