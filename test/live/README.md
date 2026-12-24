# Live test against AWS KMS (Task 14)

The harness for the plan's Task 14, steps 1–7: an app (`convex/`) that mounts the component from this repo's source, one internal action per step, and a plain Bun script for the release. It runs at the desk, by the orchestrator, on the throwaway Convex cloud dev deployment `<livetest deployment>` (project `convex-secrets-livetest`), against the KMS keys and IAM user Task 5a made in `us-east-1`. A local rehearsal against a fake KMS is at the end.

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

Every step returns JSON to paste into `docs/verified-live.md`: each operation's outcome (`ok`, or its error `code`, `causes` and text) and latency in ms, counts, `expectations` with an overall `pass`, and `kmsEndpoint` (`aws`, or `override` when `LIVETEST_KMS_ENDPOINT` sends calls to a fake: never on the live run). Test values are random, made and compared inside the action (`matches`). **No step returns a value, a ciphertext or a credential, and only `step5` returns a data key** (its job is to test release; see step 5). Error text has AWS account ids masked as `<account>`; the IAM user's name and key ids still appear in refusals and `check()` details.

Keyrings are named `lt-…`, each KMS keyring with the fixed context `{ instance: "lt-1" }`, as the IAM policy requires (`cs:keyring` like `lt-*`, `instance` = `lt-1`, no context keys beyond `cs:keyring`, `cs:group`, `cs:tenant`, `instance`). Groups are fresh per run (`<step>-<runId>`), most under a tenant `lt-tenant-<runId>`, so CloudTrail shows all four context keys.

| Keyring          | Kind                 | Key       | Context                           | Used by                                                                                         |
| ---------------- | -------------------- | --------- | --------------------------------- | ----------------------------------------------------------------------------------------------- |
| `lt-a`           | KMS                  | A         | `instance: lt-1`                  | steps 1, 3                                                                                      |
| `lt-b2`          | KMS                  | A         | `instance: lt-2` (refused by IAM) | step 2                                                                                          |
| `lt-r<runId>`    | KMS, recorded        | A, then B | `instance: lt-1`                  | step 4 rotation (fresh per run: a key a rotation replaced can't be returned to on that keyring) |
| `lt-ma`, `lt-mb` | KMS, recorded        | A, B      | `instance: lt-1`                  | step 4 moves                                                                                    |
| `lt-env`         | env (`SECRETS_KEKS`) |           |                                   | step 4 move from env                                                                            |
| `lt-rel`         | KMS, `releasable`    | A         | `instance: lt-1`                  | step 5                                                                                          |

Key ids are read from the deployment's environment on every call (and refused unless they are key ARNs in `us-east-1`), so `bunx convex env set` switches them with no redeploy.

## 0. Set up (orchestrator)

**Each command below is one shell command, run from the repo root in a fresh shell** (nothing carries over between them, so each starts with `cd test/live`). No value is ever on a command line, echoed or printed: each is fetched inside the command that sets it (`op read …` inside `$(…)`; the `op://` paths are placeholders for wherever the orchestrator keeps them), checked non-empty (an empty stdin would set an empty variable) and piped to `convex env set`.

Build once: `bun install && bun run build` (step 5 opens with the built `dist/envelope.js`).

Select the deployment, after a preflight: none of `CONVEX_DEPLOY_KEY`, `CONVEX_DEPLOYMENT`, `CONVEX_DEPLOYMENT_TOKEN`, `CONVEX_SELF_HOSTED_URL` or `CONVEX_SELF_HOSTED_ADMIN_KEY` may be exported, since each overrides `test/live/.env.local` and would send this app (and its public `sealedFor`) to another deployment. `deployment select` writes `test/live/.env.local` (ignored by `test/live/.gitignore`, so nothing is left untracked); the names listed must be `<livetest deployment>`'s:

```sh
cd test/live && for n in CONVEX_DEPLOY_KEY CONVEX_DEPLOYMENT CONVEX_DEPLOYMENT_TOKEN CONVEX_SELF_HOSTED_URL CONVEX_SELF_HOSTED_ADMIN_KEY; do [ -z "$(printenv "$n")" ] || { echo "$n is exported: unset it" >&2; exit 1; }; done && bunx convex deployment select '<livetest deployment>' && bunx convex env list --names-only
```

Variables:

```sh
cd test/live && v="$(op read 'op://<vault>/<livetest user>/access key id')" && [ -n "$v" ] && printf '%s' "$v" | bunx convex env set LIVETEST_AWS_ACCESS_KEY_ID
cd test/live && v="$(op read 'op://<vault>/<livetest user>/secret access key')" && [ -n "$v" ] && printf '%s' "$v" | bunx convex env set LIVETEST_AWS_SECRET_ACCESS_KEY
cd test/live && v="$(op read 'op://<vault>/<livetest keys>/key a arn')" && [ -n "$v" ] && printf '%s' "$v" | bunx convex env set LIVETEST_KMS_KEY_A
cd test/live && v="$(op read 'op://<vault>/<livetest keys>/key b arn')" && [ -n "$v" ] && printf '%s' "$v" | bunx convex env set LIVETEST_KMS_KEY_B
```

`SECRETS_KEKS` gets a new `lt-env` version appended to whatever it holds (its other keyrings' versions kept), refused if it already has an `lt-env:1` (a second one would be a duplicate version: leave the existing one, which `lt-env` then uses). A failed read stops the command before anything is set; an unset variable reads as empty (the CLI says so on stderr), so the value becomes just the new version:

```sh
cd test/live && cur="$(bunx convex env get SECRETS_KEKS)" && case ",$cur," in *,lt-env:1:*) echo "SECRETS_KEKS already has lt-env:1: keep it" >&2; exit 1;; esac && v="${cur:+$cur,}lt-env:1:$(openssl rand -base64 32)" && [ -n "$v" ] && printf '%s' "$v" | bunx convex env set SECRETS_KEKS
```

Confirm the names (`LIVETEST_SEALED_TOKEN` is not set here: step 5 sets and removes it). **`LIVETEST_KMS_ENDPOINT` must not be among them**: it sends every KMS call to a local fake (`testEndpoints`), and every result says which (`kmsEndpoint` must be `aws`):

```sh
cd test/live && bunx convex env list --names-only
```

Deploy (this replaces the deployment's functions with this app; the component's tables stay). `CONVEX_TMPDIR` is a folder on the repo's filesystem, outside the repo; `--typecheck disable` because the CLI finds no `tsc` binary (`bun run check` type-checks this app):

```sh
cd test/live && mkdir -p "$HOME/.cache/convex-tmp" && CONVEX_TMPDIR="$HOME/.cache/convex-tmp" bunx convex dev --once --typecheck disable --tail-logs disable
```

## 1. Round trip

```sh
cd test/live && bunx convex run live:step1
```

`createGroup` (a tenant's group), `put` ×3 (one creating a single-tenant group), `get` ×3 (`matches`), `list` and `check` on `lt-a`. Expect `pass: true`; `check`'s report has `latencyMs`, the KMS round trip.

## 2. Another fixed context value

```sh
cd test/live && bunx convex run live:step2
```

`lt-b2` is key A with `{ instance: "lt-2" }`. Expect `createGroup` refused with `access_denied`, `check()` on `lt-b2` not ok with the context-condition cause among its `causes`, and, in the same call, `check()` on `lt-a` ok.

**What proves it is the control, not the cause list.** AWS's denial text is the same for an alias ARN in the policy and an unmatched context condition, so `check()` lists both causes for any refusal (`contextCauseListed` and `aliasCauseListed` are both true): they show the causes are offered, not which one applied. The evidence is that `lt-a` and `lt-b2` differ only in `instance` and only `lt-b2` is refused. Each result carries this as `note`.

## 3. The IAM policy names the alias ARN (orchestrator swaps the policy)

1. Save the IAM user's inline policy as it is (`aws iam get-user-policy`), then replace it with `aws iam put-user-policy`: the same policy, with the alias ARN (not the key ARN) as the `Resource` of its key statements. The live user's policy is an inline policy, so this is an inline-policy swap, not a managed-policy version. IAM changes take a few seconds to apply: wait about 30 s.
2. `cd test/live && bunx convex run live:step3`: expect `check()` and `createGroup` on `lt-a` refused (`refused: true`, `access_denied`) with the alias cause listed. The keyring's config still names the key ARN: only the policy changed. If it isn't refused yet, wait and run it again.
3. Restore the saved policy with `aws iam put-user-policy`, read it back and check it is byte-identical to the saved one, wait, and confirm: `cd test/live && bunx convex run live:step3 '{"expect":"ok"}'` (a check and a round trip that pass).

As in step 2, the alias cause is listed for any refusal; the evidence is refused under the alias policy against `expect: "ok"` under the original, with nothing else changed.

## 4. KEK rotation and moves

```sh
cd test/live && bunx convex run live:step4
# or one part at a time:
cd test/live && bunx convex run live:step4 '{"parts":["rotate"]}'
cd test/live && bunx convex run live:step4 '{"parts":["moveKms"]}'
cd test/live && bunx convex run live:step4 '{"parts":["moveEnv"]}'
```

- `rotate`: a group on a fresh `lt-r<runId>` under key A; the keyring re-declared on key B and `rotateKek` run; the job awaited; values read back; then a confirming `rotateKek`, which must re-wrap nothing (no `kek_rotated` event since it started). Both job waits share one deadline, `waitMs` from the action's start (default 240000, at most 450000), so the action ends well inside Convex's 600 s. `credentialPurposes` lists what the recording callback was asked: `rewrap:B` during the job means `ReEncrypt` (`reEncryptUsed: true`), and the reads after it ask `unwrap:B`, so the group's stored ARN is now key B's.
- `moveKms`: a group moved from `lt-ma` (A) to `lt-mb` (B): `unwrap:A` then `wrap:B` (a move is `Decrypt` then `Encrypt`), and reads after it `unwrap:B` on `lt-mb`.
- `moveEnv`: a group moved from `lt-env` to `lt-mb`: `wrap:B`, then reads `unwrap:B`.

The parts use disjoint keyrings, so no move overlaps the rotation. If the rotation job outlasts the wait (`rotate.job.finished: false`), poll it, then read the values back against the hashes stored when they were put:

```sh
cd test/live && bunx convex run live:jobStatus '{"jobId":"<rotate.jobId>"}'
cd test/live && bunx convex run live:verifyGroup '{"keyring":"lt-r<runId>","key":"B","group":"lt4r-<runId>","tenant":"lt-tenant-<runId>"}'
```

IAM needs `kms:ReEncryptFrom` on A and `kms:ReEncryptTo` on B for the rotation, `kms:Decrypt` on A and `kms:Encrypt` on B for the KMS move.

## 5. Release, opened outside Convex

**`live:step5` returns a data key, by design**: it releases the DEK of a throwaway group it just made (`lt-rel`, three random values) with purpose `live-test`, and returns it with each value's SHA-256. Run it **only** into the script through a pipe, never to a terminal, file or log. One command reads the deployment's URL from `.env.local` (`CONVEX_URL`, written there by `deployment select` or at the latest by the deploy; the command stops if it is missing), makes a fresh token, sets it on the deployment, runs the step into the script, and removes the token whatever the outcome (a failed removal fails the command):

```sh
cd test/live && set -o pipefail && U="$(sed -n 's/^CONVEX_URL=//p' .env.local)" && [ -n "$U" ] && T="$(openssl rand -hex 32)" && printf '%s' "$T" | bunx convex env set LIVETEST_SEALED_TOKEN && bunx convex run live:step5 | CONVEX_URL="$U" LIVETEST_SEALED_TOKEN="$T" bun open-sealed.ts; rc=$?; bunx convex env remove LIVETEST_SEALED_TOKEN || rc=1; exit $rc
```

The script reads the key from stdin first, fetches the group's `sealed` records from `live:sealedFor` with `ConvexHttpClient`, opens them with `openSealed` from `@sayedhfatimi/convex-secrets/envelope` (resolved by the package name from the package root, through `package.json` `exports`, to `dist/envelope.js`: the file the published package ships), and prints only names, `matches` (by hash), timings, `resolvedTo` and step 5's own result without the key. It exits 1 unless everything matches.

`sealedFor` is public because a script outside Convex can call only public functions. It returns ciphertexts only (useless without the released key), refuses unless `LIVETEST_SEALED_TOKEN` is set on the deployment (at least 32 characters) and the caller's token equals it (compared by SHA-256, in fixed time), and serves only step 5's `lt5-…` groups. With the token removed after the step, it refuses everything.

## 6. CloudTrail (orchestrator)

CloudTrail's event history (us-east-1) shows KMS calls 5 to 15 minutes after they are made. For the run's window, from the live IAM user, this prints each event's name, error code and the **names** of its context keys (never their values): the encryption context's keys, and for `ReEncrypt` the destination context's keys with the source context's in the last column:

```sh
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=kms.amazonaws.com \
  --start-time <run start, ISO> --end-time <run end, ISO> --output json |
  jq -r '.Events[].CloudTrailEvent | fromjson
    | select(.userIdentity.userName == "<livetest IAM user>")
    | [.eventName, .errorCode // "ok",
       ((.requestParameters.encryptionContext // .requestParameters.destinationEncryptionContext // {}) | keys | join(",")),
       ((.requestParameters.sourceEncryptionContext // {}) | keys | join(","))]
    | @tsv' | sort | uniq -c
```

Expect, for `GenerateDataKey`, `Decrypt`, `Encrypt` and `ReEncrypt` (both contexts): context keys `cs:keyring`, `cs:group`, `instance`, plus `cs:tenant` for tenants' groups (the `check()` probe group `cs:check` has none), and **nothing else**: no values, no names of secrets. To see the values themselves (identifiers: keyring, group, tenant, `lt-1`/`lt-2`), drop `| keys` for a sample. Step 2's and step 3's refused calls appear as `GenerateDataKey` with `errorCode` `AccessDenied` and **no context at all**: CloudTrail logs a refused call with no request parameters, so step 2's `instance` `lt-2` never appears (the live run of 2026-12-24 showed four, none with a context). The control is the step's own result, not CloudTrail. `DescribeKey` carries no context.

## 7. Notes for docs/verified-live.md

Record, with the date and the commit deployed: each step's `pass` and expectations; latencies (createGroup, put, get, `check`'s `latencyMs`, the rotation job's `runMs`); step 2's control and step 3's refused/ok pair (the `causes` lists are the same for any refusal; see step 2); step 4's `credentialPurposes` and `reEncryptUsed`; step 5's `resolvedTo` and `matches`; the CloudTrail key set. State what wasn't proven: a move across AWS accounts (same code, a second credentials callback; not tested), rotation across regions or accounts, throttling, Multi-Region keys, per-tenant keys. The IAM stand-in used locally (`fake-iam-kms.ts`) proves only that the harness reports refusals; the live run is what proves IAM's behaviour.

## Clean-up (orchestrator)

- Remove the deployment's variables, each with `cd test/live && bunx convex env remove <name>`: `LIVETEST_AWS_ACCESS_KEY_ID`, `LIVETEST_AWS_SECRET_ACCESS_KEY`, `LIVETEST_KMS_KEY_A`, `LIVETEST_KMS_KEY_B`, `LIVETEST_SEALED_TOKEN` (if step 5 was interrupted before removing it), and `SECRETS_KEKS` (or, if it held other keyrings' versions, set it back without the `lt-env` version, with the same fetch-and-pipe form as step 0).
- The access key revoked by Sayed (confirmed); the IAM user and its policy deleted; both keys scheduled for deletion at 7 days. The test AWS account's other recorded KMS and IAM objects checked unchanged.

## Rehearsing locally (no AWS)

Against a local backend and the fake KMS behind the IAM stand-in, from the repo root, in one shell (other names and ports than the repo's usual `cs-convex` and `cs-fake-kms`):

```sh
S="$(mktemp -d)"                                  # holds the admin key
CS_NETWORK=cs-live-net CS_CONVEX_NAME=cs-live CS_CONVEX_PORT=3350 scripts/convex-up.sh > "$S/backend.env"
while IFS='=' read -r k v; do export "$k=$v"; done < "$S/backend.env"   # read, never sourced
docker run -d --name cs-live-kms --network cs-live-net -p 127.0.0.1:3352:4010 \
  -v "$PWD:/repo:ro" -w /repo -e PORT=4010 \
  oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b \
  bun test/live/fake-iam-kms.ts
bun run build
cd test/live
# Fake keys (test/fake-kms-server.ts) and AWS's documented example key; nothing real.
printf '%s' arn:aws:kms:us-east-1:111122223333:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f1 | bunx convex env set LIVETEST_KMS_KEY_A
printf '%s' arn:aws:kms:us-east-1:111122223333:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f2 | bunx convex env set LIVETEST_KMS_KEY_B
printf '%s' http://cs-live-kms:4010 | bunx convex env set LIVETEST_KMS_ENDPOINT
printf '%s' AKIAIOSFODNN7EXAMPLE | bunx convex env set LIVETEST_AWS_ACCESS_KEY_ID
printf '%s' wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY | bunx convex env set LIVETEST_AWS_SECRET_ACCESS_KEY
printf 'lt-env:1:%s' "$(openssl rand -base64 32)" | bunx convex env set SECRETS_KEKS
mkdir -p "$HOME/.cache/convex-tmp" && CONVEX_TMPDIR="$HOME/.cache/convex-tmp" bunx convex dev --once --typecheck disable --tail-logs disable
bunx convex run live:step1
bunx convex run live:step2
curl -s -XPOST 127.0.0.1:3352/_iam/alias -d '{"on":true}'    # the alias-ARN policy stand-in
bunx convex run live:step3
curl -s -XPOST 127.0.0.1:3352/_iam/alias -d '{"on":false}'
bunx convex run live:step3 '{"expect":"ok"}'
bunx convex run live:step4
set -o pipefail; T="$(openssl rand -hex 32)" && printf '%s' "$T" | bunx convex env set LIVETEST_SEALED_TOKEN && bunx convex run live:step5 | CONVEX_URL=http://127.0.0.1:3350 LIVETEST_SEALED_TOKEN="$T" bun open-sealed.ts; bunx convex env remove LIVETEST_SEALED_TOKEN
curl -s 127.0.0.1:3352/_fake/calls                   # each call's op, key and context (no blobs)
rm .env.local; cd ../..
docker rm -f cs-live cs-live-kms && docker network rm cs-live-net && rm -r "$S"
```

Every local result says `kmsEndpoint: "override"`. The rehearsal regenerates `convex/_generated` (committed); commit it if it changed.
