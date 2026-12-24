# Verified live, and what is not yet

This page says what is checked today, what is not, and what the live test against real AWS KMS will prove. Green tests are not evidence that a service behaves as its documentation says, so a capability is called proven only once it has run against the real thing.

**The live test against real AWS KMS has not run yet.** Until it has passed, the AWS KMS keyring is **experimental until its live test has passed**: its code runs against a fake KMS in every test, and its request signing and several of KMS's error replies were checked against real KMS from an app action ([below](#checked-against-real-aws-kms-from-an-app-action)), but no call has yet reached real KMS from the deployed component. The env keyring needs no outside service.

## What is checked today

On every change, with no AWS credentials:

- **The stored format**: the test vectors in [Stored format](format.md#test-vectors) are checked byte for byte, and a ciphertext or wrapped data key moved to another name, group, tenant, keyring or key version fails with `integrity`.
- **The component's suite**, in `convex-test`: groups, puts, reads, lists and deletes on both kinds of keyring; `wrong_context` for a KMS keyring from a query or mutation and for a group created from a mutation; releases and `sealed`; KEK rotation as a paged, resumable job, with unreachable groups listed; DEK rotation and moves, racing puts included; the readiness check; events and pruning.
- **The KMS provider**, against the fake KMS, which answers KMS's JSON API: request signing (SigV4-shaped for `kms`, the region from the key ARN), the encryption context, `Decrypt` pinned to the stored ARN, `ReEncrypt` and its `Decrypt` and `Encrypt` fallback, per-tenant keys, retries of throttling and 5xx replies and none of `AccessDeniedException`, `InvalidCiphertextException` and `IncorrectKeyException`, the error classes, the ranked causes, and credentials scrubbed from every error.
- **The example app's suite**, against the fake KMS: every sample on these pages runs, and the docs' code blocks are type-checked copies of it.

`convex-test` doesn't enforce the runtime's own rules (it doesn't refuse key generation in a mutation, for one), so CI's backend job checks those on a real backend.

## On a real self-hosted backend, in CI

On every pull request, CI's `backend` job deploys the example app to a real self-hosted Convex backend (the pinned backend image), its `users` keyring pointed at a fake KMS served over HTTP through `testEndpoints`, and runs probes against it. They were green on pull request #1. They prove:

- WebCrypto AES-GCM and the seeded `getRandomValues` in real mutations and queries: an env keyring's put in a mutation and get in a query;
- the runtime's refusal of `crypto.subtle.generateKey` in a mutation, which is why data keys are made only in actions;
- KMS calls (signed `fetch`, buffered bodies) from real component actions, to the fake KMS over HTTP, and `wrong_context` for a KMS keyring's group read from a query;
- the component's `SECRETS_KEKS`, bound to the app's variable, re-read on every call: a version added with `convex env set` is used with no redeploy, and KEK rotation moves groups to it;
- a released key opening the group's `sealed` records in a separate process, using only the built `@sayedhfatimi/convex-secrets/envelope` entry;
- a deployment with `SECRETS_KEKS` unset: env keyrings fail with `key_unavailable`, and KMS keyrings work.

## Checked against real AWS KMS, from an app action

On 2026-12-24, a desk spike called the component's KMS caller (`kmsCall`, at commit `f1fad9d`) from an action of an app on a Convex cloud dev deployment, against real KMS keys in `us-east-1`. That is the component's request code from an app action, **not yet the deployed component**, which the live test proves. It showed:

- SigV4 signing accepted for every operation the component uses;
- the error replies as KMS really sends them: `InvalidCiphertextException` (without a message), `IncorrectKeyException`, `InvalidSignatureException`, `UnrecognizedClientException`, `DisabledException`, a key pending deletion, `NotFoundException` for another region's key ARN, `MissingAuthenticationTokenException`, and `AccessDeniedException` as an HTTP 400 with its text in `Message`;
- an IAM policy naming an alias ARN and an encryption-context condition that doesn't match give the identical denial, which is why `check()` ranks causes instead of naming one;
- IAM evaluates a `kms:EncryptionContext:cs:keyring` condition on the component's context keys.

None of that yet proves the deployed component end to end, or that every IAM condition on the [AWS KMS](aws-kms.md) page matches as described.

## What the live test will prove

The live test runs the example app on a Convex cloud dev deployment against real AWS KMS, in a throwaway set of keys and IAM users, and will check:

- a round trip through the deployed bundle, in Convex's default runtime: a group made by `GenerateDataKey`, values put and read back by a pinned `Decrypt`;
- with an IAM user whose policy conditions on one fixed context value, a group under another value is refused;
- an IAM policy naming an alias ARN fails, and `check()` names the operation refused and lists the alias ARN among the causes;
- KEK rotation to a second key by `ReEncrypt`, a group moved between two KMS keyrings (two keys in one account), and a group moved from an env keyring to KMS;
- a released data key opens the group's `sealed` records in a plain Bun script using only `@sayedhfatimi/convex-secrets/envelope`;
- CloudTrail shows the encryption context's identifiers and nothing else.

Each result will be recorded here, with its evidence, when the test has run; a failure is fixed, or the claim narrowed, before the keyring is called supported.

## Not in the planned live test

- **A move between KMS keys in different AWS accounts.** It runs the same code as a move within one account, with a second credentials callback, but it will not be tested across accounts.
- **KEK rotation across regions or accounts** (the `Decrypt` and `Encrypt` fallback): unit-tested only.
- **Throttling**: KMS's request quotas will not be provoked; the retries are unit-tested against the fake.
- **Multi-Region keys** (`mrk-` ids): accepted, unit-tested only.
- **Per-tenant keys** (a `keyArn` from the credentials callback): unit-tested only.
- **Disabled keys and keys pending deletion counted by `check()`** (`groupsNeedingMissingVersions` on a KMS keyring): unit-tested only.
