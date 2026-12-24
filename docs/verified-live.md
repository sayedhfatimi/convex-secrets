# Verified live, and what is not yet

This page says what is checked today, what is not, and what the live test against real AWS KMS will prove. Green tests are not evidence that a service behaves as its documentation says, so a capability is called proven only once it has run against the real thing.

**The live test against real AWS KMS has not run yet.** Until it has passed, the AWS KMS keyring is **experimental until its live test has passed**: its code runs against an in-memory fake KMS in every test, and its requests and replies follow KMS's documented JSON API, but no call has yet reached real KMS from a deployed component. The env keyring needs no outside service.

## What is checked today

On every change, with no AWS credentials:

- **The stored format**: the test vectors in [Stored format](format.md#test-vectors) are checked byte for byte, and a ciphertext or wrapped data key moved to another name, group, tenant, keyring or key version fails with `integrity`.
- **The component's suite**, in `convex-test`: groups, puts, reads, lists and deletes on both kinds of keyring; `wrong_context` for a KMS keyring from a query or mutation and for a group created from a mutation; releases and `sealed`; KEK rotation as a paged, resumable job, with unreachable groups listed; DEK rotation and moves, racing puts included; the readiness check; events and pruning.
- **The KMS provider**, against the fake KMS, which answers KMS's JSON API: request signing (SigV4-shaped for `kms`, the region from the key ARN), the encryption context, `Decrypt` pinned to the stored ARN, `ReEncrypt` and its `Decrypt` and `Encrypt` fallback, per-tenant keys, retries of throttling and 5xx replies and none of `AccessDeniedException`, `InvalidCiphertextException` and `IncorrectKeyException`, the error classes, the ranked causes, and credentials scrubbed from every error.
- **The example app's suite**, against the fake KMS: every sample on these pages runs, and the docs' code blocks are type-checked copies of it.

None of that proves that AWS KMS answers as its documentation says, that the signed requests are accepted, or that IAM conditions match the way the [AWS KMS](aws-kms.md) page describes. Nor does `convex-test` enforce the runtime's own rules: it doesn't refuse key generation in a mutation, for one.

## What the live test will prove

The live test runs the example app on a Convex cloud dev deployment against real AWS KMS, in a throwaway set of keys and IAM users, and will check:

- a round trip through the deployed bundle, in Convex's default runtime: a group made by `GenerateDataKey`, values put and read back by a pinned `Decrypt`;
- with an IAM user whose policy conditions on one fixed context value, a group under another value is refused;
- an IAM policy naming an alias ARN fails, and `check()` names the operation refused and ranks the alias first among the causes;
- KEK rotation to a second key by `ReEncrypt`, a group moved between two KMS keyrings (two keys in one account), and a group moved from an env keyring to KMS;
- a released data key opens the group's `sealed` records in a plain Bun script using only `@sayedhfatimi/convex-secrets/envelope`;
- CloudTrail shows the encryption context's identifiers and nothing else.

Each result will be recorded here, with its evidence, when the test has run; a failure is fixed, or the claim narrowed, before the keyring is called supported.

## Not in the planned live test

- **A move between KMS keys in different AWS accounts.** It runs the same code as a move within one account, with a second credentials callback, but it will not be tested across accounts.
- **KEK rotation across regions or accounts** (the `Decrypt` and `Encrypt` fallback): unit-tested only.
- **Throttling**: KMS's request quotas will not be provoked; the retries are unit-tested against the fake.
- **Multi-Region keys** (`mrk-` ids): accepted, unit-tested only.
