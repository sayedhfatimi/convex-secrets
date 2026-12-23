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
repo="$(pwd)"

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
  // Value 1 of docs/format.md's vectors opens through the packed code.
  const dek = Uint8Array.from({ length: 32 }, (_, i) => i);
  const ref = { tenant: 't1', group: 'user:abc', name: 'bybit-key' };
  const sealed = 'AcDBwsPExcbHyMnKy2MnVRUSG+J+8LaP0VeMijc4B4ZNRcJszkuzJ2+RtcXwWXJWXX5vqg2eKBCV';
  const plain = await m.openValue(dek, ref, sealed);
  if (plain !== 'correct horse battery staple') throw new Error('vector did not open');
  const group = { ...ref, formatVersion: 1, dekVersion: 1, secrets: [{ name: ref.name, ciphertext: sealed, updatedAt: 0 }] };
  const released = { dek: Buffer.from(dek).toString('base64'), dekVersion: 1, formatVersion: 1 };
  const opened = await m.openSealed(released, group);
  if (opened[ref.name] !== plain) throw new Error('openSealed did not open the vector');
  console.log('ok $name/envelope opens the format vector');
  // A refusal is the entry's own SecretsError class.
  if (typeof m.SecretsError !== 'function') throw new Error('SecretsError is not exported');
  const refused = await m.openValue(dek, { ...ref, name: 'other' }, sealed).catch((e) => e);
  if (!(refused instanceof m.SecretsError) || refused.code !== 'integrity') {
    throw new Error('a moved value was not refused with SecretsError integrity');
  }
  console.log('ok $name/envelope refuses a moved value with SecretsError');
"

# Its declarations type-check where `convex` is absent, with skipLibCheck off,
# so a worker's own strict build is not broken by an import of convex types.
# No DOM lib either: the declarations name nothing beyond ES2022.
cat >check.ts <<'TS'
import {
  type ErrorCode,
  FORMAT_VERSION,
  openSealed,
  type ReleasedKey,
  type SealedGroup,
  SecretsError,
} from "@sayedhfatimi/convex-secrets/envelope";
export const open = (k: ReleasedKey, s: SealedGroup): Promise<Record<string, string>> =>
  openSealed(k, s);
export const v: 1 = FORMAT_VERSION;
export const codeOf = (e: unknown): ErrorCode | undefined =>
  e instanceof SecretsError ? e.code : undefined;
TS
cat >tsconfig.json <<'JSON'
{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["ES2022"],
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "strict": true,
    "skipLibCheck": false,
    "noEmit": true,
    "types": []
  },
  "files": ["check.ts"]
}
JSON
"$repo/node_modules/.bin/tsc" -p tsconfig.json
echo "ok $name/envelope declarations type-check without convex (skipLibCheck off)"
