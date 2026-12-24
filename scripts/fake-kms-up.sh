#!/usr/bin/env bash
# Start (or restart) the fake AWS KMS the backend probes run against
# (test/fake-kms-server.ts, run by bun in a container with this repo
# mounted read-only) and print the example app's env lines for it on
# stdout:
#
#   EXAMPLE_KMS_KEY_ID=arn:aws:kms:us-east-1:111122223333:key/…
#   EXAMPLE_KMS_ENDPOINT=http://cs-fake-kms:4010
#   EXAMPLE_AWS_ACCESS_KEY_ID=<dummy>
#   EXAMPLE_AWS_SECRET_ACCESS_KEY=<dummy>
#
# Set them on the deployment with:
#
#   scripts/fake-kms-up.sh | while IFS='=' read -r name value; do
#     bunx --bun convex env set "$name" "$value" < /dev/null
#   done
#
# (`< /dev/null`: a CLI reading stdin would eat the loop's next line,
# EXAMPLE_KMS_ENDPOINT, and the dummy key would go to real AWS.)
#
# It joins the docker network CS_NETWORK (default cs-net, created if
# missing), where scripts/convex-up.sh's backend is too. The fake is
# CS_FAKE_KMS_NAME there (default cs-fake-kms), a single-label host name
# `testEndpoints` accepts. The probes reach it at
# http://127.0.0.1:${CS_FAKE_KMS_PORT:-3342}.
#
# The AWS key is a dummy (AWS's documented example key): the fake checks a
# request's SigV4 shape, not its signature, holds nothing real and calls
# nothing. A restart forgets every key, and so every group wrapped under
# one. Remove it with `docker rm -f cs-fake-kms`.
set -euo pipefail

cd "$(dirname "$0")/.."

# Pinned by digest (resolved 2026-12-10 with `docker buildx imagetools
# inspect oven/bun:1.4.5-alpine`): the bun CI runs.
BUN_IMAGE="oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b"
NETWORK="${CS_NETWORK:-cs-net}"
NAME="${CS_FAKE_KMS_NAME:-cs-fake-kms}"
PORT="${CS_FAKE_KMS_PORT:-3342}"
# The first of FAKE_KMS_KEYS in test/fake-kms-server.ts.
KEY_ID="arn:aws:kms:us-east-1:111122223333:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f1"

if [ ! -d node_modules/aws4fetch ]; then
  echo "run bun install first: the fake imports the KMS provider" >&2
  exit 1
fi

docker network inspect "$NETWORK" >/dev/null 2>&1 ||
  docker network create "$NETWORK" >/dev/null

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --network "$NETWORK" \
  -p "127.0.0.1:${PORT}:4010" \
  -v "$PWD:/repo:ro" -w /repo -e PORT=4010 \
  "$BUN_IMAGE" bun test/fake-kms-server.ts >/dev/null
echo "started $NAME on 127.0.0.1:${PORT}" >&2

for _ in $(seq 1 60); do
  if curl -sf "http://127.0.0.1:${PORT}/_fake/keys" >/dev/null; then
    echo "EXAMPLE_KMS_KEY_ID=${KEY_ID}"
    echo "EXAMPLE_KMS_ENDPOINT=http://${NAME}:4010"
    echo "EXAMPLE_AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    echo "EXAMPLE_AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    exit 0
  fi
  sleep 0.5
done
echo "$NAME is not answering on 127.0.0.1:${PORT}" >&2
docker logs --tail 50 "$NAME" >&2
exit 1
