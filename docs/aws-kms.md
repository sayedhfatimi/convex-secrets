# AWS KMS

A KMS keyring wraps each group's data key (DEK) with an AWS KMS key, which never leaves AWS. This page covers the key, the key policy, a least-privilege IAM policy for each operation, the encryption context the component sends, the credentials callback, per-tenant keys, and how KMS's refusals and outages surface.

**Status: the AWS KMS keyring is supported, live-tested against AWS KMS on 2026-12-24.** Its live test ran from a deployed component against real KMS in `us-east-1`: a round trip, IAM refusals by a context value and by an alias ARN, KEK rotation by `ReEncrypt`, moves, a release and CloudTrail. Not proven live: moves across AWS accounts, not tested across accounts (the same code as a move within one, with a second callback); and KEK rotation across regions or accounts, throttling, Multi-Region keys and per-tenant keys, which are unit-tested against the fake KMS. [Verified live, and what is not yet](verified-live.md) lists what was proven and the rest of what wasn't.

## How the component calls KMS

Every KMS call is a `fetch` from a component action, to `https://kms.<region>.amazonaws.com`, signed with SigV4 by [aws4fetch](https://github.com/mhart/aws4fetch). There is no AWS SDK and no Node action, so the component stays in Convex's default runtime. The region is the key ARN's.

| What the component does                                    | KMS operation                                                   |
| ---------------------------------------------------------- | --------------------------------------------------------------- |
| Make a group (`createGroup`, a first `put`, `rotateGroup`) | `GenerateDataKey` (`AES_256`)                                   |
| Read or write a value, release a key                       | `Decrypt`, with `KeyId` pinned to the ARN stored with the group |
| Rotate the KEK, both keys in one region and account        | `ReEncrypt`: the DEK never leaves KMS                           |
| Rotate the KEK, across regions or accounts                 | `Decrypt` under the old key, `Encrypt` under the new            |
| Move a group onto a KMS keyring                            | `Encrypt` (and `Decrypt` when the source is a KMS keyring)      |
| Check the keyring                                          | `DescribeKey` (optional), `GenerateDataKey`, `Decrypt`          |

Throttling (`ThrottlingException`, an HTTP 400 at KMS, or a bare HTTP 429), timeouts, `KeyUnavailableException` and every 5xx reply, whatever its code, are retried up to 3 attempts in all, with backoff, before the call fails with `kms_unavailable` (`key_unavailable` for `KeyUnavailableException`). `AccessDeniedException`, `InvalidCiphertextException` and `IncorrectKeyException`, which KMS sends as HTTP 400, are never retried ([Errors](errors.md)).

## The key

A symmetric encryption key (`SYMMETRIC_DEFAULT`, usage `ENCRYPT_DECRYPT`), single-Region or multi-Region. Declare it by its **key ARN**, `arn:aws:kms:<region>:<account>:key/<id>`: an alias ARN and a bare key id are refused, because the component stores and pins the ARN KMS answers with, and an IAM policy must name the key ARN anyway.

- **Unwrap pins the stored ARN.** Each group stores the ARN that wrapped its DEK, and every `Decrypt` names it. Changing the keyring's `keyId`, or repointing an alias, never breaks an existing group: new groups go under the new key, old ones keep reading under theirs until [`rotateKek`](rotation.md#rotating-a-keyrings-kek) moves them.
- **AWS's automatic key rotation needs nothing from the component.** KMS keeps the old key material under the same ARN.
- **A disabled key, or one pending deletion,** fails its groups with `key_unavailable` naming the ARN, and `check()` counts the groups on it. Re-enable it, or cancel the deletion, and they read again. A key whose deletion has completed is gone: so is every group under it.

## The key policy

The key policy must let IAM policies grant access to the key, with AWS's default statement, before any IAM policy (and any of its conditions) applies:

```json
{
  "Sid": "EnableIamPolicies",
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
  "Action": "kms:*",
  "Resource": "*"
}
```

A key created in the console with its defaults has it. Without it, every call is refused with the same `AccessDeniedException` a missing allow gives.

## A least-privilege IAM policy

Give the component its own IAM user or role, and a policy naming the key ARN, never an alias ARN (an alias ARN in `Resource` covers the alias, not the key). The template below, for the keyring `users` with the fixed context `{ "app": "example" }`, allows what each operation needs and nothing else:

- `kms:GenerateDataKey` and `kms:Decrypt`, always.
- `kms:Encrypt`, `kms:ReEncryptFrom` and `kms:ReEncryptTo`, for KEK rotation and moves. Leave them out until you rotate or move; `ReEncryptFrom` is checked on the old key and `ReEncryptTo` on the new, so one principal needs both.
- `kms:DescribeKey`, optional, **in a statement of its own with no context condition**: `DescribeKey` carries no encryption context, so an allow that conditions on one never matches it. Without it, `check()` infers the key's usage and spec from its round trip.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SecretsUseKey",
      "Effect": "Allow",
      "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "Condition": {
        "StringEquals": {
          "kms:EncryptionContext:cs:keyring": "users",
          "kms:EncryptionContext:app": "example"
        },
        "ForAllValues:StringEquals": {
          "kms:EncryptionContextKeys": [
            "cs:keyring",
            "cs:group",
            "cs:tenant",
            "app"
          ]
        }
      }
    },
    {
      "Sid": "SecretsRotateAndMove",
      "Effect": "Allow",
      "Action": ["kms:Encrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo"],
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "Condition": {
        "StringEquals": {
          "kms:EncryptionContext:cs:keyring": "users",
          "kms:EncryptionContext:app": "example"
        },
        "ForAllValues:StringEquals": {
          "kms:EncryptionContextKeys": [
            "cs:keyring",
            "cs:group",
            "cs:tenant",
            "app"
          ]
        }
      }
    },
    {
      "Sid": "SecretsDescribeKey",
      "Effect": "Allow",
      "Action": "kms:DescribeKey",
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  ]
}
```

- `StringEquals` on `kms:EncryptionContext:<key>` compares the value case-sensitively; the entry's name matches case-insensitively. Pair it with `ForAllValues:StringEquals` on `kms:EncryptionContextKeys`, so a request carrying any other context key is refused too.
- For a rotation to a second key, list both ARNs in `SecretsRotateAndMove`'s `Resource` (or give each its statement): `ReEncryptFrom` is checked on the old one, `ReEncryptTo` on the new. List the new ARN in `SecretsUseKey` too: new groups call `GenerateDataKey` under it, and every group the rotation moved is read with `Decrypt` pinned to it. Keep the old ARN there until no group is left under it.
- Condition on `kms:EncryptionContext:cs:tenant` or a fixed entry (an instance id) to give each tenant's or instance's credentials only its own groups ([Tenants](tenants.md)).
- **`check()` probes as the group `cs:check`**, with no tenant; nothing is stored under it. A policy that conditions `kms:EncryptionContext:cs:group` on your app's group names (a `StringLike` on `user:*`, say) must also allow `cs:check`, or `check()` is denied at its round trip while every real group works.
- **The probe carries no `cs:tenant`**, only `cs:keyring`, `cs:group` and the keyring's fixed entries. A `StringEquals` on `kms:EncryptionContext:cs:tenant`, or on any context key the probe doesn't carry, never matches it, so `check()` is denied. Either have your callback return separate credentials for purpose `check`, whose policy allows the probe's context, or add a statement allowing `GenerateDataKey` and `Decrypt` for the group `cs:check` with no `cs:tenant` key: `"StringEquals": { "kms:EncryptionContext:cs:group": "cs:check" }` with `"Null": { "kms:EncryptionContext:cs:tenant": "true" }`. The component stores nothing under `cs:check`, so as long as no group of your own has that name, the statement opens nothing.

## The encryption context

Every call for a group carries this encryption context, and the same context wraps, unwraps and re-encrypts:

| Key          | Value                                    |
| ------------ | ---------------------------------------- |
| `cs:keyring` | the keyring's name                       |
| `cs:group`   | the group's name                         |
| `cs:tenant`  | the group's tenant, only when it has one |
| your keys    | the keyring's fixed `context` entries    |

- **Identifiers only.** KMS writes the context in plain text to CloudTrail, so it holds names your app chose, never a value. Choose group names and tenants that are ids, not personal data.
- **A refused call may be logged without its context.** In the live test, CloudTrail logged the four `GenerateDataKey` calls KMS refused (`AccessDenied`) with no request parameters, so they didn't show which group or tenant each refusal was for; the `access_denied` error your app gets names the keyring ([Verified live](verified-live.md#step-6-cloudtrail)).
- **The `cs:` keys are the component's own**: a fixed `context` key may not start with `cs:` in any letter case, `$` or `_`, and no two may differ only by case, since IAM matches context key names case-insensitively. At most 8 fixed entries, each key and value at most 128 characters.
- **Fixed values must stay the same for the life of the data.** A DEK wrapped under one context can't be unwrapped under another, so changing a fixed value makes every group under the keyring unreadable, with `integrity`, until it is changed back. To change one, declare a new keyring with the new context and move the groups ([Rotation](rotation.md#moving-a-group-to-another-keyring)).

A secret's own name is not in the KMS context: one DEK serves a whole group. It is bound into its value's associated data instead ([Stored format](format.md#associated-data)), so a value can't be moved to another name.

## The credentials callback

A KMS keyring names an internal query or action of your app as `credentials`. The component calls it for each KMS call, with the keyring, the tenant (when the group has one), the purpose and the key ARN the call is about, uses the answer for that call only, and keeps nothing. `awsEnvCredentials` builds the common case, one AWS key from environment variables:

```ts
/**
 * The only place an AWS key is read. The component calls it for each KMS
 * call (with the keyring, the tenant, the purpose and the key ARN), uses the
 * answer in memory and keeps nothing. It reads the variables by name, so the
 * key lives in the deployment's environment, never in code; with either one
 * unset it answers `null` and the component refuses the call with
 * `credentials_failed`.
 */
export const aws = awsEnvCredentials({
  accessKeyId: "EXAMPLE_AWS_ACCESS_KEY_ID",
  secretAccessKey: "EXAMPLE_AWS_SECRET_ACCESS_KEY",
  sessionToken: "EXAMPLE_AWS_SESSION_TOKEN",
});
```

- Return `null` when the deployment has no AWS key: the call fails with `credentials_failed`. Throw for anything else; your error's text is never passed on, since it may quote a secret.
- For temporary credentials (an assumed role), return the session token too, and fresh credentials on each call.
- The purpose (`generate`, `unwrap`, `wrap`, `rewrap`, `release`, `check`) lets a callback hand out narrower keys, or refuse a `release` it doesn't expect ([`Purpose`](reference/hooks.md#purpose)).

## Per-tenant keys

The callback may also return a `keyArn`: the tenant's own KMS key, used for the tenant's new groups, for KEK rotation and for moves, **never to unwrap**, which always pins the ARN stored with the group. Deleting a tenant's data for good is then scheduling its key's deletion. The keyring's `keyId` serves tenants with no key of their own, and is the key `check()` probes; per-tenant keys are not probed.

```ts
/**
 * The credentials callback of the `teams` keyring: the app's AWS key, and
 * the team's own key ARN for new wraps. The component never uses `keyArn`
 * to unwrap: it pins the ARN stored with the group.
 */
export const teamCredentials = internalQuery({
  args: credentialsArgs,
  handler: async (_ctx, args): Promise<Credentials | null> => {
    const accessKeyId = process.env.EXAMPLE_AWS_ACCESS_KEY_ID;
    const secretAccessKey = process.env.EXAMPLE_AWS_SECRET_ACCESS_KEY;
    if (!accessKeyId || !secretAccessKey) return null;
    const keyArn =
      args.tenant === undefined ? undefined : TEAM_KEYS[args.tenant];
    return {
      accessKeyId,
      secretAccessKey,
      ...(keyArn === undefined ? {} : { keyArn }),
    };
  },
});
```

A deployment per customer needs no per-tenant keys: each one simply declares its own key.

**Give each deployment its own key**, dev and prod included. Nothing deployment-specific is bound into the encryption context or the wrapped blob, so if two deployments share a KMS key and their credentials may use it, a snapshot of one's tables, imported into the other, opens there ([Security](security.md#what-it-doesnt-protect-against)).

## Accounts and regions

A key lives in one region and one account. The component signs each call for its key's region. Moving a group between keyrings whose keys are in different accounts needs no cross-account key policy: both keyrings stay declared during the move, each with its own credentials callback, and the group is unwrapped with one and wrapped with the other. KEK rotation within one keyring across regions or accounts falls back to `Decrypt` under the old key and `Encrypt` under the new, asking the keyring's callback for each, with the key ARN the call is about, so it can return a different AWS key for each.
