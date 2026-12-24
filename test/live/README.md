# Live test against AWS KMS (Task 14)

The harness for the plan's Task 14, steps 1–7: an app (`convex/`) that mounts the component from this repo's source, one internal action per step, and a plain Bun script for the release. It runs at the desk, by the orchestrator, on the throwaway Convex cloud dev deployment `convex-secrets-livetest`, against the KMS keys and IAM user Task 5a made in `us-east-1`. A local rehearsal against a fake KMS is at the end.

**Cost:** a handful of KMS requests (about 50 for steps 1–5, counted against the fake; at $0.03 per 10,000), on keys that already exist. CloudTrail event history and the Convex dev deployment cost nothing.

## What is here

| File                          | What                                                                                                                                              |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `convex/convex.config.ts`     | the component, mounted from `../../../src/component`, with `SECRETS_KEKS` optional on the app and bound                                           |
| `convex/live.ts`              | `step1`…`step5`, `jobStatus`, `verifyGroup` (internal) and `sealedFor` (public, token-guarded)                                                    |
| `convex/harness.ts`           | the per-call client, keyrings, timing and redaction                                                                                               |
| `convex/credentials.ts`       | `aws` (the shipped `awsEnvCredentials`) and `recorded` (the same key, from an action that records each call's purpose and key ARN, never the key) |
| `open-sealed.ts`              | step 5's worker: opens the released group with only `@sayedhfatimi/convex-secrets/envelope`                                                       |
| `fake-iam-kms.ts`             | local rehearsals only: the fake KMS behind a stand-in for the live IAM policy                                                                     |
| `convex.json`, `package.json` | so the Convex CLI deploys this folder; the repo's own functions dir stays `example/convex`                                                        |

Every step returns JSON to paste into `docs/verified-live.md`: each operation's outcome (`ok`, or its error `code`, `causes` and text) and latency in ms, counts, and `expectations` with an overall `pass`. Test values are random, made and compared inside the action (`matches`). **No step returns a value, a ciphertext or a credential, and only `step5` returns a data key** (its job is to test release; see step 5). Error text has AWS account ids masked as `<account>`; the IAM user's name and key ids still appear in refusals and `check()` details.

Keyrings are named `lt-…`, each KMS keyring with the fixed context `{ instance: "lt-1" }`, as the IAM policy requires (`cs:keyring` like `lt-*`, `instance` = `lt-1`, no context keys beyond `cs:keyring`, `cs:group`, `cs:tenant`, `instance`). Groups are fresh per run (`<step>-<runId>`), most under a tenant `lt-tenant-<runId>`, so CloudTrail shows all four context keys.

| Keyring          | Kind                 | Key       | Context                           | Used by                                                                                         |
| ---------------- | -------------------- | --------- | --------------------------------- | ----------------------------------------------------------------------------------------------- |
| `lt-a`           | KMS                  | A         | `instance: lt-1`                  | steps 1, 3                                                                                      |
| `lt-b2`          | KMS                  | A         | `instance: lt-2` (refused by IAM) | step 2                                                                                          |
| `lt-r<runId>`    | KMS, recorded        | A, then B | `instance: lt-1`                  | step 4 rotation (fresh per run: a key a rotation replaced can't be returned to on that keyring) |
| `lt-ma`, `lt-mb` | KMS, recorded        | A, B      | `instance: lt-1`                  | step 4 moves                                                                                    |
| `lt-env`         | env (`SECRETS_KEKS`) |           |                                   | step 4 move from env                                                                            |
| `lt-rel`         | KMS, `releasable`    | A         | `instance: lt-1`                  | step 5                                                                                          |

Key ids are read from the deployment's environment on every call, so `bunx convex env set` switches them with no redeploy.

## 0. Set up (orchestrator)

From the repo root: `bun install`, then `bun run build` (step 5 opens with the built `dist/envelope.js`). Then, in `test/live`:

```sh
cd test/live
# test/live/.env.local (git-ignored) must name the livetest deployment, e.g.
#   CONVEX_DEPLOYMENT=dev:<name>     # convex-secrets-livetest's dev deployment
# (`bunx convex dev --configure existing` writes it). Deploying replaces the
# deployment's functions with this app; the component's tables stay.
```

Environment variables, by name; every value from stdin, never on the command line or printed. Check each value is non-empty before piping it (an empty stdin sets an empty variable):

```sh
set_from() { [ -n "$2" ] || { echo "$1 is empty" >&2; return 1; }; printf '%s' "$2" | bunx convex env set "$1"; }
set_from LIVETEST_AWS_ACCESS_KEY_ID     "$ACCESS_KEY_ID"      # the livetest IAM user's key
set_from LIVETEST_AWS_SECRET_ACCESS_KEY "$SECRET_ACCESS_KEY"
set_from LIVETEST_KMS_KEY_A             "$KEY_A_ARN"           # key ARNs, us-east-1
set_from LIVETEST_KMS_KEY_B             "$KEY_B_ARN"
set_from SECRETS_KEKS                   "lt-env:1:$(openssl rand -base64 32)"
LIVETEST_SEALED_TOKEN="$(openssl rand -hex 32)"               # kept in this shell for step 5
set_from LIVETEST_SEALED_TOKEN "$LIVETEST_SEALED_TOKEN"
bunx convex env list | cut -d= -f1                             # names only
```

If `SECRETS_KEKS` already holds other keyrings' versions, append `,lt-env:1:<base64>` to its value rather than replace it. **`LIVETEST_KMS_ENDPOINT` must not be set on the cloud deployment**: it sends every KMS call to a local fake (`testEndpoints`); unset, calls go to real KMS. Check it is absent from the list above.

Deploy:

```sh
bunx convex dev --once --typecheck disable --tail-logs disable
```

(`bun run check` type-checks this app; the CLI finds no `tsc` binary. If it warns that `/tmp` is on another filesystem, set `CONVEX_TMPDIR` to a folder on this one.)

## 1. Round trip

```sh
bunx convex run live:step1
```

`createGroup` (a tenant's group), `put` ×3 (one creating a single-tenant group), `get` ×3 (`matches`), `list` and `check` on `lt-a`. Expect `pass: true`; `check`'s report has `latencyMs`, the KMS round trip.

## 2. Another fixed context value

```sh
bunx convex run live:step2
```

`lt-b2` is key A with `{ instance: "lt-2" }`. Expect `createGroup` refused with `access_denied`, and `check()` not ok with the context-condition cause among its `causes` (`contextCauseListed: true`).

## 3. The IAM policy names the alias ARN (orchestrator swaps the policy)

1. Make the IAM policy version that names the alias ARN (not the key ARN) the default. IAM changes take a few seconds to apply: wait about 30 s.
2. `bunx convex run live:step3`: expect `check()` and `createGroup` on `lt-a` refused (`refused: true`, `access_denied`) and the alias cause listed (`aliasCauseListed: true`). The keyring's config still names the key ARN: only the policy changed. If it isn't refused yet, wait and run it again.
3. Restore the original policy version as the default, wait, and confirm: `bunx convex run live:step3 '{"expect":"ok"}'` (a check and a round trip that pass).

## 4. KEK rotation and moves

```sh
bunx convex run live:step4
# or one part at a time:
bunx convex run live:step4 '{"parts":["rotate"]}'
bunx convex run live:step4 '{"parts":["moveKms"]}'
bunx convex run live:step4 '{"parts":["moveEnv"]}'
```

- `rotate`: a group on a fresh `lt-r<runId>` under key A; the keyring re-declared on key B and `rotateKek` run; the job awaited (`waitMs`, default 240000, at most 300000); values read back; then a confirming `rotateKek`, which must re-wrap nothing (no `kek_rotated` event since it started). `credentialPurposes` lists what the recording callback was asked: `rewrap:B` during the job means `ReEncrypt` (`reEncryptUsed: true`), and the reads after it ask `unwrap:B`, so the group's stored ARN is now key B's.
- `moveKms`: a group moved from `lt-ma` (A) to `lt-mb` (B): `unwrap:A` then `wrap:B` (a move is `Decrypt` then `Encrypt`), and reads after it `unwrap:B` on `lt-mb`.
- `moveEnv`: a group moved from `lt-env` to `lt-mb`: `wrap:B`, then reads `unwrap:B`.

The parts use disjoint keyrings, so no move overlaps the rotation. If the rotation job outlasts the wait (`rotate.job.finished: false`), poll it, then read the values back against the hashes stored when they were put:

```sh
bunx convex run live:jobStatus '{"jobId":"<rotate.jobId>"}'
bunx convex run live:verifyGroup '{"keyring":"lt-r<runId>","key":"B","group":"lt4r-<runId>","tenant":"lt-tenant-<runId>"}'
```

IAM needs `kms:ReEncryptFrom` on A and `kms:ReEncryptTo` on B for the rotation, `kms:Decrypt` on A and `kms:Encrypt` on B for the KMS move.

## 5. Release, opened outside Convex

**`live:step5` returns a data key, by design**: it releases the DEK of a throwaway group it just made (`lt-rel`, three random values) with purpose `live-test`, and returns it with each value's SHA-256. Run it **only** into the script through a pipe, never to a terminal, file or log:

```sh
cd test/live
export CONVEX_URL="https://<name>.convex.cloud"   # the livetest deployment's URL
export LIVETEST_SEALED_TOKEN                        # from step 0, same shell
set -o pipefail
bunx convex run live:step5 | bun open-sealed.ts
```

The script reads the key from stdin, fetches the group's `sealed` records from `live:sealedFor` with `ConvexHttpClient`, opens them with `openSealed` from `@sayedhfatimi/convex-secrets/envelope` (resolved by the package name from the package root, through `package.json` `exports`, to `dist/envelope.js`: the file the published package ships), and prints only names, `matches` (by hash), timings, `resolvedTo` and step 5's own result without the key. It exits 1 unless everything matches.

`sealedFor` is public because a script outside Convex can call only public functions. It returns ciphertexts only (useless without the released key), refuses unless `LIVETEST_SEALED_TOKEN` is set on the deployment (at least 32 characters) and the caller's token equals it (compared by SHA-256, in fixed time), and serves only step 5's `lt5-…` groups.

## 6. CloudTrail (orchestrator)

CloudTrail's event history (us-east-1) shows KMS calls 5 to 15 minutes after they are made. For the run's window, from the live IAM user:

```sh
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=kms.amazonaws.com \
  --start-time <run start, ISO> --end-time <run end, ISO> --output json |
  jq -r '.Events[].CloudTrailEvent | fromjson
    | select(.userIdentity.userName == "<livetest IAM user>")
    | [.eventName, .errorCode // "ok",
       ((.requestParameters.encryptionContext // .requestParameters.destinationEncryptionContext // {}) | keys | join(","))]
    | @tsv' | sort | uniq -c
```

Expect, for `GenerateDataKey`, `Decrypt`, `Encrypt` and `ReEncrypt` (`sourceEncryptionContext` and `destinationEncryptionContext`): context keys `cs:keyring`, `cs:group`, `instance`, plus `cs:tenant` for tenants' groups (the `check()` probe group `cs:check` has none), and **nothing else**: no values, no names of secrets. Step 2's calls appear with `errorCode` `AccessDenied` and `instance` `lt-2`; step 3's as `AccessDenied` too. `DescribeKey` carries no context.

## 7. Notes for docs/verified-live.md

Record, with the date and the commit deployed: each step's `pass` and expectations; latencies (createGroup, put, get, `check`'s `latencyMs`, the rotation job's `runMs`); step 2's and 3's `causes`; step 4's `credentialPurposes` and `reEncryptUsed`; step 5's `resolvedTo` and `matches`; the CloudTrail key set. State what wasn't proven: a move across AWS accounts (same code, a second credentials callback; not tested), rotation across regions or accounts, throttling, Multi-Region keys, per-tenant keys. The IAM stand-in used locally (`fake-iam-kms.ts`) proves only that the harness reports refusals; the live run is what proves IAM's behaviour.

## Clean-up (orchestrator)

- Remove the deployment's variables: `LIVETEST_AWS_ACCESS_KEY_ID`, `LIVETEST_AWS_SECRET_ACCESS_KEY`, `LIVETEST_KMS_KEY_A`, `LIVETEST_KMS_KEY_B`, `LIVETEST_SEALED_TOKEN`, and `SECRETS_KEKS` (or its `lt-env` version) with `bunx convex env remove <name>`; `unset LIVETEST_SEALED_TOKEN` in the shell.
- The access key revoked by Sayed (confirmed); the IAM user and its policy deleted; both keys scheduled for deletion at 7 days. Plutarc's recorded KMS and IAM objects checked unchanged.

## Rehearsing locally (no AWS)

Against a local backend and the fake KMS behind the IAM stand-in, from the repo root (other names and ports than the repo's usual `cs-convex` and `cs-fake-kms`):

```sh
S="$(mktemp -d)"                                  # holds the admin key
CS_NETWORK=cs-live-net CS_CONVEX_NAME=cs-live CS_CONVEX_PORT=3350 scripts/convex-up.sh > "$S/backend.env"
while IFS='=' read -r k v; do export "$k=$v"; done < "$S/backend.env"   # read, never sourced
docker run -d --name cs-live-kms --network cs-live-net -p 127.0.0.1:3352:4010 \
  -v "$PWD:/repo:ro" -w /repo -e PORT=4010 \
  oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b \
  bun test/live/fake-iam-kms.ts
cd test/live
# Fake keys (test/fake-kms-server.ts) and AWS's documented example key; nothing real.
printf '%s' arn:aws:kms:us-east-1:111122223333:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f1 | bunx convex env set LIVETEST_KMS_KEY_A
printf '%s' arn:aws:kms:us-east-1:111122223333:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f2 | bunx convex env set LIVETEST_KMS_KEY_B
printf '%s' http://cs-live-kms:4010 | bunx convex env set LIVETEST_KMS_ENDPOINT
printf '%s' AKIAIOSFODNN7EXAMPLE | bunx convex env set LIVETEST_AWS_ACCESS_KEY_ID
printf '%s' wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY | bunx convex env set LIVETEST_AWS_SECRET_ACCESS_KEY
printf 'lt-env:1:%s' "$(openssl rand -base64 32)" | bunx convex env set SECRETS_KEKS
export LIVETEST_SEALED_TOKEN="$(openssl rand -hex 32)"
printf '%s' "$LIVETEST_SEALED_TOKEN" | bunx convex env set LIVETEST_SEALED_TOKEN
CONVEX_TMPDIR="$S" bunx convex dev --once --typecheck disable --tail-logs disable
bunx convex run live:step1
bunx convex run live:step2
curl -s -XPOST 127.0.0.1:3352/_iam/alias -d '{"on":true}'    # the alias-ARN policy stand-in
bunx convex run live:step3
curl -s -XPOST 127.0.0.1:3352/_iam/alias -d '{"on":false}'
bunx convex run live:step3 '{"expect":"ok"}'
bunx convex run live:step4
(cd ../.. && bun run build)
CONVEX_URL=http://127.0.0.1:3350 bunx convex run live:step5 | CONVEX_URL=http://127.0.0.1:3350 bun open-sealed.ts
curl -s 127.0.0.1:3352/_fake/calls                   # each call's op, key and context (no blobs)
docker rm -f cs-live cs-live-kms && docker network rm cs-live-net && rm -r "$S"
```

The rehearsal regenerates `convex/_generated` (committed); commit it if it changed.
