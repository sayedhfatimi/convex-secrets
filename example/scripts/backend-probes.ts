/**
 * The self-hosted runtime check: the example app on a real self-hosted
 * Convex backend, its `users` keyring sent to a fake AWS KMS
 * (`test/fake-kms-server.ts`) through `testEndpoints`. It drives the probe
 * functions in `example/convex/probes.ts` (internal: the CLI holds the admin
 * key) through `bunx --bun convex run` and proves what convex-test can't:
 * WebCrypto and the seeded `getRandomValues` in a real mutation and query,
 * the runtime's refusal of `crypto.subtle.generateKey` in a mutation, KMS
 * calls from real actions, the component env bound to the app's
 * `SECRETS_KEKS` and re-read on every call (changed with `convex env set`,
 * no redeploy), what an action still running during such a change sees (a
 * component call it makes afterwards gets the new value; a variable it had
 * already read still shows the old value), a released key opened in this process with only
 * `@sayedhfatimi/convex-secrets/envelope`, and a deployment with
 * `SECRETS_KEKS` unset. Exits 1 if any check fails. CI's `backend` job runs
 * it on every PR; locally, on a fresh backend (it changes the deployment's
 * env, and expects no groups but its own):
 *
 *   backend="$(mktemp)"                             # mode 600: the admin key
 *   CS_CONVEX_NAME=cs-probe CS_CONVEX_PORT=3340 scripts/convex-up.sh > "$backend"
 *   # Read, never sourced: the key holds a `|`.
 *   while IFS='=' read -r name value; do export "$name=$value"; done < "$backend"
 *   rm "$backend"
 *   scripts/fake-kms-up.sh | while IFS='=' read -r name value; do
 *     bunx --bun convex env set "$name" "$value" < /dev/null
 *   done
 *   bunx --bun convex env set SECRETS_KEKS "app:1:$(openssl rand -base64 32)" < /dev/null
 *   bunx --bun convex env set EXAMPLE_PROBES 1 < /dev/null   # probes.ts refuses otherwise
 *   bunx --bun convex deploy -y
 *   bun run build                                   # the envelope entry's dist
 *   bun example/scripts/backend-probes.ts
 *
 * (`< /dev/null`: a CLI reading stdin would eat the loop's next line,
 * `EXAMPLE_KMS_ENDPOINT`, and the dummy key would go to real AWS.)
 *
 * Env: `CONVEX_SELF_HOSTED_URL` and `CONVEX_SELF_HOSTED_ADMIN_KEY` (the
 * deployment) and `FAKE_KMS_URL` (the fake as this script reaches it;
 * default `http://127.0.0.1:3342`). It reads the deployment's
 * `SECRETS_KEKS` to append a second version, and never prints it; under
 * GitHub Actions each key it makes is masked first.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  CheckReport,
  GetResult,
  JobStatus,
  ReleasedKey,
  SealedGroup,
} from "../../src/client/index.js";

const root = resolve(import.meta.dirname, "../..");
const env = process.env;
const url = need("CONVEX_SELF_HOSTED_URL");
const adminKey = need("CONVEX_SELF_HOSTED_ADMIN_KEY");
const fakeUrl = env.FAKE_KMS_URL ?? "http://127.0.0.1:3342";
/** The package's envelope entry, resolved as a worker would (the built `dist`). */
const ENVELOPE = "@sayedhfatimi/convex-secrets/envelope";

function need(name: string): string {
  const value = env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

// The CLI reads the deployment from this file alone, never a .env.local.
// It holds the admin key: the directory goes on any exit.
const dir = mkdtempSync(join(tmpdir(), "backend-probes-"));
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
  process.on(signal, () => process.exit(1));
}
const envFile = join(dir, "deployment.env");
writeFileSync(
  envFile,
  `CONVEX_SELF_HOSTED_URL="${url}"\nCONVEX_SELF_HOSTED_ADMIN_KEY="${adminKey}"\n`,
  { mode: 0o600 },
);

/** Keys and values the probes hold: never printed, even in an error. */
const secrets: string[] = [adminKey];

/** `detail` as one line (at most 400 characters), with every held secret in it redacted. */
function text(detail: unknown): string {
  let out = typeof detail === "string" ? detail : JSON.stringify(detail);
  for (const s of secrets) {
    if (s !== "") out = out.split(s).join("<redacted>");
  }
  out = out.replace(/\s+/g, " ").trim();
  return out.length > 400 ? `${out.slice(0, 400)}…` : out;
}

/** Holds `value` as a secret: redacted here, masked in a GitHub Actions log. */
function secret(value: string): string {
  secrets.push(value);
  if (env.GITHUB_ACTIONS === "true") console.log(`::add-mask::${value}`);
  return value;
}

/** How long one `convex` subcommand may take before it is killed. */
const CLI_TIMEOUT_MS = 120_000;

/** Process groups of commands still running, killed if this script exits first. */
const running = new Set<number>();
process.on("exit", () => {
  for (const pid of running) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {}
  }
});

/**
 * Runs `command` (stdin closed, or fed `input`) in a process group of its
 * own; its stdout, or throws with its stderr (redacted). After `timeoutMs` it kills the whole
 * group and settles at once: `close` never comes while a grandchild (the
 * `convex` that `bunx` starts, say) still holds the pipes.
 */
function runCommand(
  command: string,
  argv: string[],
  label: string,
  timeoutMs: number,
  input?: string,
): Promise<string> {
  return new Promise((done, fail) => {
    const child = spawn(command, argv, {
      cwd: root,
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      detached: true,
    });
    // A command that exits without reading it fails on its exit code.
    child.stdin?.on("error", () => {});
    child.stdin?.end(input);
    const pid = child.pid;
    if (pid !== undefined) running.add(pid);
    let out = "";
    let err = "";
    let settled = false;
    const settle = (finish: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (pid !== undefined) running.delete(pid);
      finish();
    };
    const timer = setTimeout(() => {
      if (pid !== undefined) {
        try {
          process.kill(-pid, "SIGKILL");
        } catch {}
      }
      child.stdout?.destroy();
      child.stderr?.destroy();
      settle(() =>
        fail(new Error(`${label}: no answer in ${timeoutMs / 1000}s`)),
      );
    }, timeoutMs);
    child.stdout?.on("data", (d) => {
      out += d;
    });
    child.stderr?.on("data", (d) => {
      err += d;
    });
    child.on("error", (e) =>
      settle(() => fail(new Error(text(`${label}: ${e.message}`)))),
    );
    child.on("close", (code) =>
      settle(() =>
        code === 0
          ? done(out)
          : fail(new Error(text(`${label}: ${err.trim()}`))),
      ),
    );
  });
}

/** Runs a `convex` subcommand, killed after `CLI_TIMEOUT_MS`. */
function convex(sub: string, ...args: string[]): Promise<string> {
  return runCommand(
    "bunx",
    ["--bun", "convex", sub, "--env-file", envFile, ...args],
    `convex ${sub} ${args[0] ?? ""}`,
    CLI_TIMEOUT_MS,
  );
}

/** A released data key in a function's printed answer (`"dek": "<base64>"`). */
const DEK_FIELD = /"dek"\s*:\s*"([A-Za-z0-9+/=]+)"/g;

/** Runs an app function (internal ones too: the CLI holds the admin key). */
async function call<T>(fn: string, args: unknown = {}): Promise<T> {
  const out = await convex("run", fn, JSON.stringify(args));
  // A released key is held (and masked) before anything else reads the
  // answer, and a parse failure never quotes it.
  for (const m of out.matchAll(DEK_FIELD)) secret(m[1] as string);
  // The CLI prints nothing for `null`.
  if (out.trim() === "") return null as T;
  try {
    return JSON.parse(out) as T;
  } catch {
    throw new Error(`convex run ${fn}: the answer is not JSON`);
  }
}

/** A deployment env variable, or "" when unset. */
async function envGet(name: string): Promise<string> {
  return (await convex("env", "get", name)).trim();
}
const envSet = (name: string, value: string) =>
  convex("env", "set", name, value);
/** `env set` with the value on stdin, so it is in no argument list. */
const envSetFromStdin = (name: string, value: string) =>
  runCommand(
    "bunx",
    ["--bun", "convex", "env", "set", "--env-file", envFile, name],
    `convex env set ${name}`,
    CLI_TIMEOUT_MS,
    value,
  );
const envRemove = (name: string) => convex("env", "remove", name);

/** A request to the fake KMS's `/_fake` routes. */
async function fake<T>(method: string, path: string, body?: unknown) {
  const res = await fetch(`${fakeUrl}${path}`, {
    method,
    ...(body === undefined
      ? {}
      : {
          body: JSON.stringify(body),
          headers: { "content-type": "application/json" },
        }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`fake ${method} ${path}: HTTP ${res.status}`);
  return (await res.json()) as T;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Polls `read` once a second until `done` holds; the last value either way. */
async function until<T>(
  read: () => Promise<T>,
  done: (value: T) => boolean,
  seconds: number,
): Promise<T> {
  let value = await read();
  for (let i = 0; i < seconds && !done(value); i++) {
    await sleep(1000);
    value = await read();
  }
  return value;
}

/** A random test value (base64url of 24 bytes), held as a secret. */
const testValue = () =>
  secret(
    Buffer.from(crypto.getRandomValues(new Uint8Array(24))).toString(
      "base64url",
    ),
  );

// ---------------------------------------------------------------------------

type Result = { probe: string; ok: boolean; detail: string };
const results: Result[] = [];

function check(probe: string, ok: boolean, detail: unknown): void {
  results.push({ probe, ok, detail: text(detail) });
  console.log(`${ok ? "PASS" : "FAIL"}  ${probe}: ${text(detail)}`);
}

/** Runs one probe; a throw fails it. */
async function probe(name: string, body: () => Promise<void>): Promise<void> {
  try {
    await body();
  } catch (e) {
    check(name, false, e instanceof Error ? e.message : String(e));
  }
}

/** What a probe function answers: the call's value, or the error's code and message. */
type Outcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const failed = (o: Outcome<unknown>) =>
  o.ok ? { ok: true } : { code: o.code, message: o.message };
const gotValue = (o: Outcome<GetResult>) =>
  o.ok && o.value.ok ? o.value.value : undefined;

type FakeCall = {
  op: string;
  keyId?: string;
  context?: Record<string, string>;
};
const fakeCalls = async () =>
  (await fake<{ calls: FakeCall[] }>("GET", "/_fake/calls")).calls;
const fakeKeys = async () =>
  (await fake<{ keys: { arn: string; state: string }[] }>("GET", "/_fake/keys"))
    .keys;
/** Whether a call's encryption context names `group`. */
const about = (c: FakeCall, group: string) =>
  Object.values(c.context ?? {}).includes(group);

// ---------------------------------------------------------------------------
// Preconditions: every KMS call goes to the fake, and the env keyring has a
// key. Nothing runs otherwise.

const endpoint = await envGet("EXAMPLE_KMS_ENDPOINT");
const keys = (await fakeKeys()).map((k) => k.arn);
const [key1, key2] = keys;
const firstKey = await envGet("EXAMPLE_KMS_KEY_ID");
if (!/^http:\/\/[a-z0-9-]+:\d+$/.test(endpoint)) {
  throw new Error(
    "the deployment's EXAMPLE_KMS_ENDPOINT is not the fake KMS (http://<single-label host>:<port>): no probe runs",
  );
}
if (key1 === undefined || key2 === undefined || firstKey !== key1) {
  throw new Error(
    "the deployment's EXAMPLE_KMS_KEY_ID is not the fake KMS's first key: no probe runs",
  );
}
const kek1 = secret(await envGet("SECRETS_KEKS"));
if (!/^app:1:[A-Za-z0-9+/]{43}=$/.test(kek1)) {
  throw new Error(
    "the deployment's SECRETS_KEKS is not one `app:1:<base64 of 32 bytes>` entry: no probe runs",
  );
}

const run = Date.now().toString(36);
const envGroup = `probe-${run}:env`;
const kmsGroup = `probe-${run}:kms`;
const NAME = "token";
const envValue = testValue();
const kmsValue = testValue();

await probe("env", async () => {
  const made = await call<Outcome<{ created: boolean }>>("probes:createGroup", {
    group: envGroup,
    keyring: "app",
  });
  const put = await call<Outcome<null>>("probes:putInMutation", {
    group: envGroup,
    name: NAME,
    value: envValue,
  });
  const got = await call<Outcome<GetResult>>("probes:getInQuery", {
    group: envGroup,
    name: NAME,
  });
  check(
    "env: put in a mutation, then get in a query, gives the value back (AES-GCM, seeded getRandomValues nonces)",
    made.ok && made.value.created && put.ok && gotValue(got) === envValue,
    { create: failed(made), put: failed(put), get: failed(got) },
  );
  const missing = await call<Outcome<null>>("probes:putInMutation", {
    group: `probe-${run}:missing`,
    name: NAME,
    value: testValue(),
    keyring: "app",
  });
  check(
    "env: put with a keyring into a missing group from a mutation is wrong_context",
    !missing.ok && missing.code === "wrong_context",
    failed(missing),
  );
});

/** The runtime's refusal of cryptographic randomness in a transaction, as the backend words it. */
const RANDOMNESS_REFUSED =
  "Can't use cryptographic randomness in queries and mutations";

await probe("runtime refusal", async () => {
  // The probe mutation catches the refusal and answers it; a call that
  // throws (no such function, say) fails this probe.
  const answer = await call<{ allowed: true } | { refused: string }>(
    "probes:generateKeyInMutation",
  );
  check(
    "runtime: crypto.subtle.generateKey in a mutation is refused by the runtime",
    "refused" in answer && answer.refused.includes(RANDOMNESS_REFUSED),
    answer,
  );
});

type Versions = { component: number[]; own: number[] };

await probe("running action", async () => {
  const bytes = secret(
    Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64"),
  );
  const added = secret(`app:2:${bytes}`);
  // Started, not awaited: it stays running while the env changes under it.
  const running = call<
    Outcome<{ signalled: boolean; before: Versions; after: Versions }>
  >("probes:liveEnv", { group: envGroup });
  // Awaited below; until then its failure is not an unhandled rejection.
  running.catch(() => {});
  try {
    const read = await until(
      () =>
        call<Outcome<GetResult>>("probes:getInQuery", {
          group: envGroup,
          name: "live-read",
        }),
      (o) => gotValue(o) !== undefined,
      60,
    );
    if (gotValue(read) === undefined) {
      // What the action itself answered, if it has: usually the cause.
      const settled = await Promise.race([
        running.catch((e: Error) => e.message),
        sleep(10_000).then(() => "still running"),
      ]);
      throw new Error(
        `the action never reported its first read: ${text(settled)}`,
      );
    }
    await envSetFromStdin("SECRETS_KEKS", `${kek1},${added}`);
    if ((await envGet("SECRETS_KEKS")) !== `${kek1},${added}`) {
      throw new Error("SECRETS_KEKS from stdin did not read back");
    }
    await call("probes:putInMutation", {
      group: envGroup,
      name: "live-changed",
      value: "1",
    });
    const answer = await running;
    const seen = answer.ok ? answer.value : undefined;
    check(
      "running action: after convex env set mid-run, a component call it makes afterwards sees SECRETS_KEKS versions 1 and 2, while the process.env variable it had already read still shows version 1",
      seen?.signalled === true &&
        seen.before.component.join() === "1" &&
        seen.before.own.join() === "1" &&
        seen.after.component.join() === "1,2" &&
        seen.after.own.join() === "1",
      seen ?? failed(answer),
    );
  } finally {
    // The action ends by itself (and the CLI is killed at its timeout):
    // no later probe runs beside it.
    await running.catch(() => {});
    await envSetFromStdin("SECRETS_KEKS", kek1);
  }
});

await probe("kms", async () => {
  const before = (await fakeCalls()).length;
  const made = await call<Outcome<{ created: boolean }>>("probes:createGroup", {
    group: kmsGroup,
    keyring: "users",
  });
  const put = await call<Outcome<null>>("probes:putInAction", {
    group: kmsGroup,
    name: NAME,
    value: kmsValue,
  });
  const got = await call<Outcome<GetResult>>("probes:getInAction", {
    group: kmsGroup,
    name: NAME,
  });
  const calls = (await fakeCalls())
    .slice(before)
    .filter((c) => about(c, kmsGroup));
  check(
    "kms: createGroup, put and get in actions go to the fake KMS and give the value back",
    made.ok &&
      made.value.created &&
      put.ok &&
      gotValue(got) === kmsValue &&
      calls.some((c) => c.op === "GenerateDataKey" && c.keyId === key1) &&
      calls.some((c) => c.op === "Decrypt"),
    {
      create: failed(made),
      put: failed(put),
      get: failed(got),
      fakeCalls: calls.map((c) => c.op),
    },
  );
  const inQuery = await call<Outcome<GetResult>>("probes:getInQuery", {
    group: kmsGroup,
    name: NAME,
  });
  check(
    "kms: get from a query is wrong_context",
    !inQuery.ok && inQuery.code === "wrong_context",
    failed(inQuery),
  );
});

await probe("release", async () => {
  const released = await call<
    Outcome<{ key: ReleasedKey; sealed: SealedGroup | null }>
  >("probes:release", { group: kmsGroup });
  if (!released.ok) {
    check("release: releaseKey and sealed", false, failed(released));
    return;
  }
  // `call` already held the key (`DEK_FIELD`).
  const { key, sealed } = released.value;
  const envelope = (await import(
    ENVELOPE
  )) as typeof import("../../src/envelope.js");
  const from = relative(root, fileURLToPath(import.meta.resolve(ENVELOPE)));
  const opened =
    sealed === null ? null : await envelope.openSealed(key, sealed);
  check(
    `release: releaseKey then sealed, opened here by ${ENVELOPE} alone`,
    from === join("dist", "envelope.js") &&
      opened !== null &&
      Object.keys(opened).join() === NAME &&
      opened[NAME] === kmsValue,
    {
      resolvedTo: from,
      dekVersion: key.dekVersion,
      sealedVersion: sealed?.dekVersion,
      opened: opened === null ? null : Object.keys(opened),
    },
  );
});

await probe("rotation", async () => {
  const bytes = secret(
    Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64"),
  );
  const kek2 = secret(`app:2:${bytes}`);
  await envSet("SECRETS_KEKS", `${kek1},${kek2}`);
  await envSet("EXAMPLE_KMS_KEY_ID", key2);
  // No redeploy: the next call sees both changes.
  const seen = await call<Outcome<CheckReport>>("probes:check", {});
  const appSeen = seen.ok ? seen.value.find((r) => r.keyring === "app") : null;
  check(
    "rotation: after convex env set (no redeploy) the next call sees SECRETS_KEKS versions 1 and 2, and existing values still read",
    appSeen?.versions?.join() === "1,2" &&
      gotValue(
        await call("probes:getInQuery", { group: envGroup, name: NAME }),
      ) === envValue &&
      gotValue(
        await call("probes:getInAction", { group: kmsGroup, name: NAME }),
      ) === kmsValue,
    seen.ok ? { appVersions: appSeen?.versions } : failed(seen),
  );

  const before = (await fakeCalls()).length;
  const jobs: Record<string, JobStatus | null> = {};
  for (const keyring of ["app", "users"]) {
    const started = await call<Outcome<{ jobId: string }>>("probes:rotateKek", {
      keyring,
    });
    if (!started.ok) throw new Error(`rotateKek ${keyring}: ${started.code}`);
    jobs[keyring] = await until(
      () =>
        call<JobStatus | null>("probes:job", { jobId: started.value.jobId }),
      (j) => j?.finished === true,
      60,
    );
  }
  const finished = Object.values(jobs).every(
    (j) =>
      j?.finished === true &&
      j.error === undefined &&
      j.unavailableCount === 0 &&
      j.done === 1,
  );
  check(
    "rotation: rotateKek on app and users finishes, each re-wrapping its one group, none unavailable",
    finished,
    Object.fromEntries(
      Object.entries(jobs).map(([k, j]) => [
        k,
        j && {
          finished: j.finished,
          done: j.done,
          unavailableCount: j.unavailableCount,
          error: j.error,
        },
      ]),
    ),
  );

  // The old keys go: values still read, so they were re-wrapped under the new ones.
  await envSet("SECRETS_KEKS", kek2);
  const rewrapped = (await fakeCalls())
    .slice(before)
    .filter((c) => about(c, kmsGroup) && c.op !== "Decrypt");
  await fake("POST", "/_fake/keys/disable", { arn: key1 });
  try {
    const envGot = await call<Outcome<GetResult>>("probes:getInQuery", {
      group: envGroup,
      name: NAME,
    });
    const kmsGot = await call<Outcome<GetResult>>("probes:getInAction", {
      group: kmsGroup,
      name: NAME,
    });
    check(
      "rotation: values read with only SECRETS_KEKS version 2 left and the first KMS key disabled",
      gotValue(envGot) === envValue &&
        gotValue(kmsGot) === kmsValue &&
        rewrapped.length > 0 &&
        rewrapped.every((c) => c.keyId === key2),
      {
        env: failed(envGot),
        kms: failed(kmsGot),
        kmsRewraps: rewrapped.map(
          (c) => `${c.op} ${c.keyId === key2 ? "key2" : c.keyId}`,
        ),
      },
    );
  } finally {
    await fake("POST", "/_fake/keys/enable", { arn: key1 });
  }
});

await probe("check", async () => {
  const report = await call<Outcome<CheckReport>>("probes:check", {});
  const of = (k: string) =>
    report.ok ? report.value.find((r) => r.keyring === k) : undefined;
  const app = of("app");
  const users = of("users");
  check(
    "check: every keyring is ready (app on version 2 with no group needing a missing one, users round-trips the fake KMS)",
    report.ok &&
      report.value.length === 2 &&
      app?.ok === true &&
      app.kind === "env" &&
      app.versions?.join() === "2" &&
      app.groupsNeedingMissingVersions === 0 &&
      users?.ok === true &&
      users.kind === "aws-kms" &&
      users.latencyMs !== undefined,
    report.ok
      ? report.value.map((r) => ({
          keyring: r.keyring,
          kind: r.kind,
          ok: r.ok,
          versions: r.versions,
          groupsNeedingMissingVersions: r.groupsNeedingMissingVersions,
          failed: r.steps.filter((s) => !s.ok).map((s) => s.step),
        }))
      : failed(report),
  );
});

await probe("unset", async () => {
  const kek2 = await envGet("SECRETS_KEKS");
  await envRemove("SECRETS_KEKS");
  try {
    const envGot = await call<Outcome<GetResult>>("probes:getInQuery", {
      group: envGroup,
      name: NAME,
    });
    check(
      "unset: with SECRETS_KEKS unset, an env read is key_unavailable naming it",
      !envGot.ok &&
        envGot.code === "key_unavailable" &&
        envGot.message.includes("SECRETS_KEKS"),
      failed(envGot),
    );
    const group = `probe-${run}:kms-unset`;
    const value = testValue();
    const made = await call<Outcome<{ created: boolean }>>(
      "probes:createGroup",
      { group, keyring: "users" },
    );
    const put = await call<Outcome<null>>("probes:putInAction", {
      group,
      name: NAME,
      value,
    });
    const got = await call<Outcome<GetResult>>("probes:getInAction", {
      group,
      name: NAME,
    });
    const old = await call<Outcome<GetResult>>("probes:getInAction", {
      group: kmsGroup,
      name: NAME,
    });
    check(
      "unset: with SECRETS_KEKS unset, the KMS keyring still creates, puts and gets",
      made.ok &&
        put.ok &&
        gotValue(got) === value &&
        gotValue(old) === kmsValue,
      {
        create: failed(made),
        put: failed(put),
        get: failed(got),
        getOld: failed(old),
      },
    );
  } finally {
    if (kek2 !== "") await envSet("SECRETS_KEKS", kek2);
  }
});

const failures = results.filter((r) => !r.ok);
console.log(
  `\n${results.length - failures.length}/${results.length} checks passed${
    failures.length
      ? `; failed: ${failures.map((f) => f.probe).join(", ")}`
      : ""
  }`,
);
process.exit(failures.length === 0 && results.length > 0 ? 0 : 1);
