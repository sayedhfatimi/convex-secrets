#!/usr/bin/env bash
# Start (or reuse) a self-hosted Convex backend, for `bun run build:codegen`
# and the runtime probes, and print its two env lines:
#
#   CONVEX_SELF_HOSTED_URL=http://127.0.0.1:3330
#   CONVEX_SELF_HOSTED_ADMIN_KEY=<key>
#
# It joins the docker network CS_NETWORK (default cs-net, created if
# missing), where it is CS_CONVEX_NAME (default cs-convex).
# CONVEX_CLOUD_ORIGIN is http://<name>:3210 and CONVEX_SITE_ORIGIN
# http://<name>:3211. CS_CONVEX_PORT (default 3330) is its host port, and
# the next port its site's. A second backend beside the first (the backend
# probes, say) takes another name and port:
#
#   CS_CONVEX_NAME=cs-probe CS_CONVEX_PORT=3340 scripts/convex-up.sh
#
# The admin key is a secret of this throwaway backend: keep it out of logs.
# The container keeps running; remove it with `docker rm -f <name>`.
set -euo pipefail

# Pinned by digest (resolved 2026-12-09 with `docker buildx imagetools
# inspect ghcr.io/convex/convex-backend:latest`; built 2026-11-30 from
# convex/convex-backend 4133a70). The image moved from
# ghcr.io/get-convex/convex-backend, which now refuses pulls; that
# repository's last :latest (June 2026) is not to be used.
CONVEX_IMAGE="ghcr.io/convex/convex-backend@sha256:2b4141b902e6557e4f238f0dd40d2cd5ab77f5094995d4d0339570a186549bf4"
NETWORK="${CS_NETWORK:-cs-net}"
NAME="${CS_CONVEX_NAME:-cs-convex}"
PORT="${CS_CONVEX_PORT:-3330}"
SITE_PORT="$((PORT + 1))"

docker network inspect "$NETWORK" >/dev/null 2>&1 ||
  docker network create "$NETWORK" >/dev/null

# A running backend of that name is reused only if it runs CONVEX_IMAGE;
# one on any other image is replaced (its data goes with it).
running_image="$(docker inspect -f '{{.Config.Image}}' "$NAME" 2>/dev/null || true)"
if [ -n "$(docker ps -q --filter "name=^${NAME}$")" ] &&
  [ "$running_image" = "$CONVEX_IMAGE" ]; then
  echo "reusing $NAME" >&2
else
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker run -d --name "$NAME" --network "$NETWORK" \
    -p "127.0.0.1:${PORT}:3210" -p "127.0.0.1:${SITE_PORT}:3211" \
    -e "CONVEX_CLOUD_ORIGIN=http://${NAME}:3210" \
    -e "CONVEX_SITE_ORIGIN=http://${NAME}:3211" \
    "$CONVEX_IMAGE" >/dev/null
  echo "started $NAME on 127.0.0.1:${PORT}" >&2
fi

for _ in $(seq 1 120); do
  if curl -sf "http://127.0.0.1:${PORT}/version" >/dev/null; then
    echo "CONVEX_SELF_HOSTED_URL=http://127.0.0.1:${PORT}"
    echo "CONVEX_SELF_HOSTED_ADMIN_KEY=$(docker exec "$NAME" ./generate_admin_key.sh 2>/dev/null | tail -n 1)"
    exit 0
  fi
  sleep 0.5
done
echo "$NAME is not answering on 127.0.0.1:${PORT}" >&2
docker logs --tail 50 "$NAME" >&2
exit 1
