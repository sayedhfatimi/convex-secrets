# Changelog

## Unreleased

### 0.1.0

The first release: a Convex component that stores secrets AES-256-GCM encrypted under one data key per group, each data key wrapped by an env key-encryption key or by AWS KMS. The AWS KMS keyring is supported, live-tested against AWS KMS on 2026-12-24; moves across AWS accounts, KEK rotation across regions or accounts, throttling, Multi-Region keys and per-tenant keys are among what is not proven live ([Verified live, and what is not yet](docs/verified-live.md)).

- **Keyrings.** `new Secrets(components.secrets, { keyrings })` declares env keyrings, whose keys are versioned entries in the component's `SECRETS_KEKS` variable (passed by the app as `app.env.SECRETS_KEKS`, optional), and AWS KMS keyrings, with a key ARN, a credentials callback (`awsEnvCredentials` builds the common case) and optional fixed encryption-context entries ([Keyrings](docs/keyrings.md)).
- **Groups and secrets.** `createGroup`, `put`, `get`, `getOrThrow`, `list`, `delete` and `deleteGroup`; values up to 32 KiB, 100 secrets a group, plain-text hints (`last4`, `first8` or your own). Every value is bound to its tenant, group and name, and every wrapped data key to its tenant, group, keyring and key version ([Groups and secrets](docs/groups-and-secrets.md)).
- **Reads and writes by runtime.** Env keyrings read in queries, mutations and actions; KMS keyrings in actions only, failing with `wrong_context` elsewhere. Data keys are made only in actions ([Reads and writes](docs/reads-and-writes.md)).
- **KMS without an SDK.** Signed `fetch` from component actions; `Decrypt` pinned to the key ARN stored with each group; per-tenant keys from the credentials callback; throttling and 5xx retried up to 3 attempts ([AWS KMS](docs/aws-kms.md)).
- **Releasing keys.** `releaseKey` for keyrings declared `releasable`, `sealed`, and `@sayedhfatimi/convex-secrets/envelope` (`openSealed`, `openValue`, `sealValue`) for workers outside Convex ([Releasing keys](docs/releasing-keys.md)).
- **Rotation.** `rotateKek` as a paged, resumable job with `job` for progress; `rotateGroup`; `moveGroup` between keyrings ([Rotation](docs/rotation.md)).
- **Check, events, errors.** `check()` with ranked causes for KMS refusals; `events` and `pruneEvents`; `SecretsError` with nine codes and no value in any message ([Check](docs/check.md), [Events](docs/events.md), [Errors](docs/errors.md)).
- **Testing.** `@sayedhfatimi/convex-secrets/test`: `register` and an in-memory fake KMS ([Testing](docs/reference/testing.md)).
- **Stored format version 1**, documented byte for byte with test vectors ([Stored format](docs/format.md)).
- **Live-tested against AWS KMS** on 2026-12-24: the AWS KMS keyring's live test passed every step against real KMS in `us-east-1`, from the deployed component ([Verified live, and what is not yet](docs/verified-live.md)).
