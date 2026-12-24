/**
 * Task 14 step 5's worker: a plain Bun script that opens a released group
 * outside Convex with only `@sayedhfatimi/convex-secrets/envelope`.
 *
 *   cd test/live && bunx convex run live:step5 | bun open-sealed.ts
 *
 * (In the live run, one command also creates, sets and removes the token:
 * see the README's step 5.)
 *
 * It reads `live:step5`'s JSON from stdin (the released key arrives through
 * the pipe and never touches disk), fetches the group's `sealed` records
 * from the public, token-guarded `live:sealedFor` with `ConvexHttpClient`,
 * opens them with `openSealed`, and prints the names and whether each value's
 * SHA-256 matches the one step 5 recorded. It never prints the key, a value
 * or a ciphertext. Exits 1 unless every value matches.
 *
 * Env: `CONVEX_URL` (the deployment's URL, e.g.
 * `https://<name>.convex.cloud`) and `LIVETEST_SEALED_TOKEN` (the value set
 * on the deployment). Run `bun run build` first: the envelope is resolved by
 * the package's own name from the package root (as a worker with the
 * package installed resolves it), through `package.json` `exports`, to
 * `dist/envelope.js`, the file the published package ships. (Not from here:
 * `test/live/package.json`, which the Convex CLI needs, makes this folder a
 * package of its own, so a bare import would not find the name.)
 */
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { ConvexHttpClient } from "convex/browser";
import { makeFunctionReference } from "convex/server";
import type { ReleasedKey, SealedGroup } from "../../src/envelope.js";

const ENVELOPE = "@sayedhfatimi/convex-secrets/envelope";
const root = resolve(import.meta.dirname, "../..");

type Release = {
  tenant?: string;
  group: string;
  key: ReleasedKey;
  expected: Record<string, string>;
};

function need(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

async function stdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

async function main(): Promise<boolean> {
  // Stdin first, always: the key leaves the pipe before anything can fail.
  const text = await stdin();
  const url = need("CONVEX_URL");
  const token = need("LIVETEST_SEALED_TOKEN");
  let input: { release?: Release | null } & Record<string, unknown>;
  try {
    input = JSON.parse(text);
  } catch {
    // Fixed text: a parser's message can quote the input, which holds the key.
    console.log(
      JSON.stringify({ ok: false, why: "stdin is not step5's JSON" }),
    );
    return false;
  }
  const release = input.release;
  if (!release) {
    console.log(JSON.stringify({ ok: false, why: "step5 released no key" }));
    return false;
  }

  const sealedFor = makeFunctionReference<"query">("live:sealedFor");
  const t0 = Date.now();
  const sealed = (await new ConvexHttpClient(url).query(sealedFor, {
    token,
    group: release.group,
    ...(release.tenant === undefined ? {} : { tenant: release.tenant }),
  })) as SealedGroup | null;
  const fetchMs = Date.now() - t0;
  if (sealed === null) {
    console.log(JSON.stringify({ ok: false, why: "no sealed records" }));
    return false;
  }

  const file = createRequire(join(root, "package.json")).resolve(ENVELOPE);
  const resolvedTo = relative(root, file);
  const envelope = (await import(
    pathToFileURL(file).href
  )) as typeof import("../../src/envelope.js");
  const t1 = Date.now();
  const opened = await envelope.openSealed(release.key, sealed);
  const openMs = Date.now() - t1;

  const names = Object.keys(release.expected).sort();
  const matches = Object.fromEntries(
    names.map((n) => [
      n,
      opened[n] !== undefined && sha256(opened[n]) === release.expected[n],
    ]),
  );
  const ok =
    resolvedTo === "dist/envelope.js" &&
    Object.keys(opened).sort().join() === names.join() &&
    Object.values(matches).every(Boolean);
  // Step 5's own result, for the record: everything but the released key.
  const { release: _release, ...step5 } = input;
  console.log(
    JSON.stringify(
      {
        ok,
        envelope: { import: ENVELOPE, resolvedTo },
        group: release.group,
        tenant: release.tenant ?? null,
        dekVersion: release.key.dekVersion,
        sealedDekVersion: sealed.dekVersion,
        sealedCount: sealed.secrets.length,
        opened: Object.keys(opened).sort(),
        matches,
        fetchMs,
        openMs,
        step5,
      },
      null,
      2,
    ),
  );
  return ok;
}

main().then(
  (ok) => process.exit(ok ? 0 : 1),
  (e: unknown) => {
    // The error's text only: no input echoed (it holds the key).
    const message = e instanceof Error ? e.message : String(e);
    console.log(JSON.stringify({ ok: false, error: message.slice(0, 300) }));
    process.exit(1);
  },
);
