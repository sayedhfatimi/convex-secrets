# Documentation

These are the pages of the convex-secrets documentation, in reading order. They are plain markdown, so they read the same here as on the docs site.

## Get started

- [Get started](get-started/README.md): install, mount with `SECRETS_KEKS`, the `Secrets` client, a first secret, and the readiness check.

## Use the component

- [Keyrings](keyrings.md): what a keyring is, env and KMS keyrings side by side, names that are permanent, and `releasable`.
- [Env keys](env-keys.md): the `SECRETS_KEKS` variable, its entries and versions, making a key, and its limits.
- [AWS KMS](aws-kms.md): the key, the key policy, a least-privilege IAM policy per operation, the encryption context, the credentials callback and per-tenant keys.
- [Groups and secrets](groups-and-secrets.md): one data key per group, names, values, hints, limits and deleting.
- [Reads and writes](reads-and-writes.md): which runtime can do what, and why: KMS is a network call, and queries and mutations get a seeded random stream.
- [Releasing keys](releasing-keys.md): handing a group's data key to a trusted worker, `sealed`, and what rotation does to a released key.
- [Envelope](envelope.md): opening a group's values outside Convex with `@sayedhfatimi/convex-secrets/envelope`.
- [Stored format](format.md): the exact bytes of a value, a wrapped data key and the associated data, with test vectors.
- [Rotation](rotation.md): rotating a keyring's KEK as a job, a group's DEK in one step, and moving groups between keyrings.
- [Check](check.md): the readiness round trip, its steps, and the ranked causes when AWS refuses.
- [Errors](errors.md): every error code, what it means, what to do, and what a client sees.
- [Events](events.md): what is recorded, what isn't, paging and pruning.
- [Tenants](tenants.md): the optional tenant on every call, where it comes from, and per-tenant KMS keys.
- [With the sibling components](with-sibling-components.md): convex-email's, convex-fleet's and convex-objects' credentials callbacks reading their keys from here.

## Trust

- [Security](security.md): what the encryption protects against and what it doesn't, randomness, released keys, and the rules for keys and names.
- [Verified live, and what is not yet](verified-live.md): what is checked today, what the AWS KMS live test of 2026-12-24 proved, and what is not proven live.

## Guides

- [Guides](guides/README.md): what the guides build.
- [Users' API keys](guides/users-api-keys.md): store each user's keys for upstream services, list them by hint, and use them on the server.
- [From env keys to AWS KMS](guides/env-to-kms.md): start on an env keyring and move groups to a KMS keyring later, with no downtime.

## API reference

- [API reference](reference/README.md): what is public, which `ctx` each method takes, and the entry format.
- [Secrets client](reference/secrets-client.md): the `Secrets` constructor, `component`, `options`, every option, `SecretsOptions` and `KeyringDecl`.
- [Mounting](reference/mounting.md): `convex.config` and `ComponentApi`.
- [Groups and secrets](reference/secrets.md): `createGroup`, `put`, `get`, `getOrThrow`, `list`, `delete`, `deleteGroup`.
- [Releasing keys](reference/release.md): `releaseKey`, `sealed`.
- [Rotation](reference/rotation.md): `rotateKek`, `job`, `rotateGroup`, `moveGroup`.
- [Check and events](reference/check-and-events.md): `check`, `events`, `pruneEvents`.
- [The credentials callback](reference/hooks.md): `CredentialsHandle`, `awsEnvCredentials`, `credentialsArgs`, `Credentials`, `Purpose`.
- [Envelope](reference/envelope.md): `openSealed`, `openValue`, `sealValue`, `FORMAT_VERSION`.
- [Types](reference/types.md): every other exported type, and `SecretsError`.
- [Testing](reference/testing.md): the `@sayedhfatimi/convex-secrets/test` helper and the fake KMS.
