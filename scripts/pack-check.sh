#!/usr/bin/env bash
# Pack the built package as npm would publish it, install the tarball in a
# throwaway project with its peer (convex), and import every runtime
# export under plain Node ESM: an extensionless relative import, or a file
# missing from `files`, fails here as it would for an app.
#
#   bun run build && scripts/pack-check.sh
#
# `./test` is not imported: it exports the TypeScript source for a
# convex-test suite (run by Vitest), not a file Node loads. The
# `./_generated/component.js` export is types only.
set -euo pipefail

cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

bun pm pack --destination "$tmp" --quiet >/dev/null
tarball="$(ls "$tmp"/*.tgz)"

convex_version="$(node -p 'require("./package.json").devDependencies.convex')"

mkdir "$tmp/app"
cd "$tmp/app"
echo '{ "name": "pack-check", "private": true, "type": "module" }' >package.json
bun add --silent "$tarball" "convex@$convex_version"

name="@sayedhfatimi/convex-secrets"
for entry in "" /envelope; do
  node --input-type=module -e "
    const m = await import('$name$entry');
    if (Object.keys(m).length === 0) throw new Error('$name$entry exports nothing');
    console.log('ok $name$entry:', Object.keys(m).join(', '));
  "
done

# A component definition only evaluates inside the Convex CLI's bundle
# (defineComponent throws elsewhere). Node resolves and links a module's
# whole import graph before it runs any of it, so reaching that throw means
# every import resolved.
for entry in /convex.config /convex.config.js; do
  node --input-type=module -e "
    try {
      await import('$name$entry');
    } catch (e) {
      if (!String(e?.message).includes('only works in Convex runtime')) throw e;
    }
    console.log('ok $name$entry: resolved and linked');
  "
done

# `./envelope` is for code outside Convex: it must load where `convex` is not
# installed, so peers are left out of this second project.
mkdir "$tmp/bare"
cd "$tmp/bare"
echo '{ "name": "pack-check-bare", "private": true, "type": "module" }' >package.json
bun add --silent --omit=peer "$tarball"
if [ -e node_modules/convex ]; then
  echo "convex is installed in the bare project: the check proves nothing" >&2
  exit 1
fi
node --input-type=module -e "
  const m = await import('$name/envelope');
  if (Object.keys(m).length === 0) throw new Error('$name/envelope exports nothing');
  console.log('ok $name/envelope without convex:', Object.keys(m).join(', '));
"
