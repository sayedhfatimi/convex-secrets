# Verified live, and what is not yet

This page says what is checked on every change, what has run against real AWS KMS, and what is still not proven live. Green tests are not evidence that a service behaves as its documentation says, so a capability is called proven only once it has run against the real thing.

**The live test against real AWS KMS ran on 2026-12-24, and every step passed** ([The live test against AWS KMS](#the-live-test-against-aws-kms)): a round trip through the deployed component, two IAM refusals each against its control, KEK rotation by `ReEncrypt`, two moves, a released key opened outside Convex, and CloudTrail read back. The AWS KMS keyring is therefore **supported, live-tested against AWS KMS on 2026-12-24**; what the test didn't cover, such as moves across AWS accounts, KEK rotation across regions or accounts, throttling, Multi-Region keys and per-tenant keys, is listed in [Not proven live](#not-proven-live). The env keyring needs no outside service.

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

On 2026-12-24, before the live test, a desk spike called the component's KMS caller (`kmsCall`, at commit `f1fad9d`) from an action of an app on a Convex cloud dev deployment, against real KMS keys in `us-east-1`. That was the component's request code from an app action, not the deployed component, which the live test below then ran. It showed:

- SigV4 signing accepted for every operation the component uses;
- the error replies as KMS really sends them: `InvalidCiphertextException` (without a message), `IncorrectKeyException`, `InvalidSignatureException`, `UnrecognizedClientException`, `DisabledException`, a key pending deletion, `NotFoundException` for another region's key ARN, `MissingAuthenticationTokenException`, and `AccessDeniedException` as an HTTP 400 with its text in `Message`;
- an IAM policy naming an alias ARN and an encryption-context condition that doesn't match give the identical denial, which is why `check()` ranks causes instead of naming one;
- IAM evaluates a `kms:EncryptionContext:cs:keyring` condition on the component's context keys.

## The live test against AWS KMS

The live test ran on 2026-12-24 from 04:29:46 to 04:31:17 UTC. Its harness, in `test/live/` (its README is the runbook), is an app that mounts the component from this repo's source, deployed at commit `9e92323` to a throwaway Convex cloud dev deployment, where the component runs in Convex's default runtime. It used two throwaway symmetric KMS keys, A and B, in `us-east-1`, in one AWS account, and an IAM user of its own whose policy allows the context `instance` `lt-1` only. Every step reported `kmsEndpoint: "aws"`: no call went to a fake. Test values were random and made inside the deployment. Steps 1 to 4 compared them there; step 5's were compared by SHA-256 hash in the Bun script, outside the deployment. No step returned a value, and only step 5 returned a data key, piped straight into the script that opened it.

Every KMS keyring carried the fixed context `{ instance: "lt-1" }`, except step 2's `lt-b2`; the env keyring `lt-env` has no context. Groups were fresh for each step, most of them under a tenant.

### Step 1: a round trip

On `lt-a` (key A): `createGroup` for a tenant's group (`GenerateDataKey`, data key version 1), three puts (one creating a single-tenant group), three gets, each value matching what was put, `list` (2 names) and `check()`, whose five steps passed (credentials, describe key, generate data key, decrypt pinned to key A's ARN, seal and open). All four expectations held.

### Step 2: another fixed context value, refused

`lt-b2` is key A with `{ instance: "lt-2" }`, used with the same IAM user as `lt-a`. Its `createGroup` was refused with `access_denied`, the AWS text being that no identity-based policy allows `kms:GenerateDataKey` on key A. `check()` on `lt-b2` passed credentials and describe key, then failed at generate data key, with the context-condition cause among its causes. In the same call, `check()` on `lt-a`, the control, passed every step.

The cause list is not the evidence: AWS's denial text is the same for an alias ARN in the policy and an unmatched context condition, so `check()` lists both for any refusal. The evidence is the control: the two keyrings share the key, the credentials and the IAM user, only `instance` differs, and only `lt-b2` was refused.

### Step 3: the IAM policy names the alias ARN

The IAM user's policy is an inline policy, so the swap was an inline-policy swap, not a managed-policy version: `put-user-policy` replaced it with one naming key A's alias ARN as the `Resource`, and after the refused run the original was put back and read back byte-identical. The keyring's config named the key ARN throughout.

- **Under the alias policy** (04:30:21 UTC): `check()` on `lt-a` passed credentials and describe key, then failed at generate data key with the alias cause listed, and `createGroup` was refused with `access_denied`, with the same AWS text as step 2's.
- **After the original was restored** (04:30:44 UTC): `check()` on `lt-a` passed every step, and `createGroup`, a put and a get (matching) succeeded.

As in step 2, the evidence is the pair: the same keyring, key and user, refused under the alias policy and working under the original.

### Step 4: KEK rotation and moves

The keyrings in this step used a credentials callback that records each call's purpose and key (never the credentials), so the results list what the component asked for, in order.

- **Rotation from key A to key B.** A group with two values on a fresh keyring on key A; the keyring re-declared on key B and `rotateKek` run. The job finished in 212 ms (`done: 1`, none unavailable), and the purposes asked were `generate:A`, `unwrap:A` four times (two puts and two reads), then `rewrap:B` during the job and no `unwrap` or `wrap`, so `reEncryptUsed` is true: the data key never left KMS. Both values read back after it, unwrapped under key B (`unwrap:B` twice). A confirming second `rotateKek` finished in 142 ms and re-wrapped nothing: one `kek_rotated` event for the first pass, none for the second. It asked the callback once more with `rewrap:B`, found the group already under B, and made no KMS call; CloudTrail has one `ReEncrypt` for the whole run.
- **A move between two KMS keyrings.** A group with two values moved from `lt-ma` (key A) to `lt-mb` (key B) by `moveGroup` in 162 ms: `unwrap:A`, then `wrap:B` (a move is `Decrypt` then `Encrypt`), then both values read back on `lt-mb`, unwrapped under key B.
- **A move from env to KMS.** A group with two values moved from the env keyring `lt-env` (its key in `SECRETS_KEKS`) to `lt-mb` in 117 ms: `wrap:B` only, then both values read back, unwrapped under key B.

All twelve expectations held.

### Step 5: a released key opened outside Convex

On the releasable keyring `lt-rel` (key A), a tenant's group with three values; `releaseKey` with purpose `live-test` released its data key (version 1, format version 1). A plain Bun script outside Convex read the key from a pipe, fetched the group's three `sealed` records from the deployment and opened them with `openSealed`. It imported `@sayedhfatimi/convex-secrets/envelope` by its package name, which resolved to `dist/envelope.js`, the file the package ships, and used nothing else of the package. All three values matched their hashes, and the sealed records' data key version (1) was the released one. The fetch took 195 ms and opening all three 1 ms.

### Step 6: CloudTrail

CloudTrail's event history for `us-east-1`, over the run's window, held 48 KMS events from the live IAM user:

| Event             | Outcome        | Count | Encryption context keys                                       |
| ----------------- | -------------- | ----- | ------------------------------------------------------------- |
| `Decrypt`         | ok             | 23    | `cs:group`, `cs:keyring`, `cs:tenant`, `instance`             |
| `Decrypt`         | ok             | 4     | `cs:group`, `cs:keyring`, `instance`                          |
| `GenerateDataKey` | ok             | 5     | `cs:group`, `cs:keyring`, `cs:tenant`, `instance`             |
| `GenerateDataKey` | ok             | 4     | `cs:group`, `cs:keyring`, `instance`                          |
| `GenerateDataKey` | `AccessDenied` | 4     | none logged                                                   |
| `Encrypt`         | ok             | 2     | `cs:group`, `cs:keyring`, `cs:tenant`, `instance`             |
| `ReEncrypt`       | ok             | 1     | the same four, in both the source and the destination context |
| `DescribeKey`     | ok             | 5     | none: it carries no context                                   |

- **Context keys:** only `cs:group`, `cs:keyring` and `instance`, plus `cs:tenant` for tenants' groups. The calls without `cs:tenant` are the single-tenant group's and `check()`'s probe group's.
- **Context values:** identifiers only. The keyrings' names, the step groups (`lt1-…`, `lt1s-…`, `lt3-…`, `lt4r-…`, `lt4m-…`, `lt4e-…`, `lt5-…`, each ending in its run id), `check()`'s probe group `cs:check`, the tenants `lt-tenant-<run id>`, and `instance` `lt-1`. No secret's name or value appears in any context.
- **The refused calls were logged without their context.** The four `AccessDenied` events, all `GenerateDataKey` (two from step 2, two from step 3), carried no request parameters at all, so step 2's context `instance` `lt-2` never appeared in CloudTrail. That is what this run observed for these four calls, not a rule AWS documents. The record of a refusal is the error the app gets, which names the keyring, not the CloudTrail event.

### Timings

Each figure is one operation's time as the live action measured it around the call, Convex's own function calls included, with three exceptions: `check()`'s `latencyMs` is its KMS round trip alone; the rotation job's figures are the job's `finishedAt` minus its `startedAt`, as the component recorded them; and the opening and fetch figures were measured by the Bun script outside Convex.

| Operation                                   | ms                                 |
| ------------------------------------------- | ---------------------------------- |
| `createGroup` on a KMS keyring              | 312 (the first call), then 111–149 |
| `createGroup` on the env keyring            | 103                                |
| `put` on a KMS keyring, existing group      | 91–136                             |
| `put` creating a single-tenant group        | 211                                |
| `put` on the env keyring                    | 81–91                              |
| `get` on a KMS keyring                      | 52–84                              |
| `list`                                      | 31                                 |
| `check()`, passing                          | 72–107 (`latencyMs` 13–14)         |
| a refused `createGroup` or `check()`        | 71–114                             |
| KEK rotation job, one group by `ReEncrypt`  | 212 (the confirming pass 142)      |
| `moveGroup`, KMS to KMS                     | 162                                |
| `moveGroup`, env to KMS                     | 117                                |
| `releaseKey`                                | 95                                 |
| opening three sealed records outside Convex | 1 (the fetch 195)                  |

## Not proven live

- **A move between KMS keys across AWS accounts.** It runs the same code as the move within one account above, with a second credentials callback, but it was not tested across accounts.
- **KEK rotation across regions or accounts** (the `Decrypt` and `Encrypt` fallback): unit-tested only. A move's `Decrypt` then `Encrypt` ran live; a rotation's fallback did not.
- **Throttling**: KMS's request quotas were not provoked; the retries are unit-tested against the fake.
- **Multi-Region keys** (`mrk-` ids): accepted, unit-tested only.
- **Per-tenant keys** (a `keyArn` from the credentials callback): unit-tested only. Every call ran under the keyring's own key.
- **Disabled keys and keys pending deletion counted by `check()`** (`groupsNeedingMissingVersions` on a KMS keyring): unit-tested only. The desk spike recorded KMS's replies for both, but no live `check()` met one.
- **`DescribeKey` refused**, which `check()` reports as a note and goes on: the live policy allowed it throughout.
- **IAM conditions refusing on other context keys.** Only the `instance` value was shown to refuse. The policy's other conditions (`cs:keyring`, and no context keys beyond the four) held for every allowed call, but no call was refused by them, and no policy conditioned on `cs:tenant` or `cs:group`.
- **Decrypt, Encrypt and ReEncrypt refused by a context condition.** Step 2 refused only `GenerateDataKey`, on a create under `instance: lt-2`; no existing wrapped key was used under another context value.
- **DEK rotation** (`rotateGroup`) on a KMS keyring: not run live.
- **KEK rotation at scale**: the job re-wrapped one group, so its paging over many groups, and a group unreachable mid-job, are unit-tested only.
- **Temporary credentials** (a session token from an assumed role): the live callback returned an access key alone.
- **`wrong_context` on a cloud deployment**: the harness called KMS keyrings from actions only. CI's probes check it on the self-hosted backend, against the fake KMS.
- **The self-hosted backend against real KMS**: the live test ran on a Convex cloud dev deployment only; CI's self-hosted probes use the fake.
- **Other regions and production deployments**: `us-east-1` and one dev deployment only.
