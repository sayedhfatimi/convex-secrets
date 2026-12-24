/// <reference types="vite/client" />
import type { GenericMutationCtx } from "convex/server";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { script, TEST_KEY_ID, TEST_SECRET } from "../../test/app/script.js";
import { credentialsQuery, testApp } from "../../test/app.js";
import { Secrets } from "../client/index.js";
import { toBase64 } from "../crypto/bytes.js";
import { wrapDek } from "../crypto/envelope.js";
import { createKmsProvider } from "../providers/aws-kms/index.js";
import { envProvider } from "../providers/env/index.js";
import {
  createFakeKms,
  type FakeKms,
  type FakeKmsOptions,
  fakeKmsProvider,
} from "../providers/fake-kms.js";
import { registerProvider, resetProviders } from "../providers/registry.js";
import type { KeyringDecl } from "../shared/convexTypes.js";
import { SecretsError } from "../shared/errors.js";
import type { CheckReport } from "../shared/types.js";

/**
 * The readiness check: a round trip through each keyring, nothing stored
 * but one `check` event a keyring. KMS keyrings run the real provider over
 * the fake KMS's `fetch`, with credentials from the test app's query handle.
 */

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const OLD_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/0987dcba-09fe-87dc-65ba-ab0987654321";

/** Env KEKs by version, as `SECRETS_KEKS` holds them for keyring `app`. */
const KEKS = {
  v1: crypto.getRandomValues(new Uint8Array(32)),
  v2: crypto.getRandomValues(new Uint8Array(32)),
  v3: crypto.getRandomValues(new Uint8Array(32)),
};
const keks = (...versions: (1 | 2 | 3)[]) =>
  versions.map((v) => `app:${v}:${toBase64(KEKS[`v${v}`])}`).join(",");

const KMS_STEPS = [
  "credentials",
  "describe key",
  "generate data key",
  "decrypt (pinned)",
  "seal and open",
];

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", keks(1, 2));
});
afterEach(() => {
  vi.unstubAllEnvs();
  resetProviders();
});

type App = ReturnType<typeof testApp>;

const vault: KeyringDecl = {
  kek: "aws-kms",
  keyId: ARN,
  credentials: { query: credentialsQuery },
  context: { app: "test" },
};

const client = (component: App["component"]) =>
  new Secrets(component, { keyrings: { app: { kek: "env" }, vault } });

function setup(options: FakeKmsOptions = {}) {
  const app = testApp();
  const fake = createFakeKms({ keys: [ARN], ...options });
  install(fake);
  return { ...app, fake, secrets: client(app.component) };
}

function install(fake: FakeKms): void {
  registerProvider("aws-kms", fakeKmsProvider(fake, { random: () => 0 }));
}

const inComponent = <T>(
  t: App["t"],
  fn: (ctx: GenericMutationCtx<never>) => Promise<T>,
) =>
  (
    t as unknown as {
      runInComponent: (
        path: string,
        fn: (ctx: GenericMutationCtx<never>) => Promise<T>,
      ) => Promise<T>;
    }
  ).runInComponent("secrets", fn);

const TABLES = ["configs", "groups", "secrets", "events", "jobs"] as const;

/** Every row of the component's tables. */
async function tables(t: App["t"]) {
  return await inComponent(t, async (ctx) => {
    const db = ctx.db as unknown as {
      query: (table: string) => { collect: () => Promise<unknown[]> };
    };
    const out: Record<string, Record<string, unknown>[]> = {};
    for (const table of TABLES) {
      out[table] = (await db.query(table).collect()) as Record<
        string,
        unknown
      >[];
    }
    return out;
  });
}

/**
 * Inserts `n` empty groups of env keyring `app` wrapped under KEK version
 * `version`, straight into the table.
 */
async function seed(
  t: App["t"],
  n: number,
  version: 1 | 2 | 3,
  prefix: string,
): Promise<void> {
  const dek = crypto.getRandomValues(new Uint8Array(32));
  const rows: Record<string, unknown>[] = [];
  for (let i = 0; i < n; i++) {
    const group = `${prefix}-${String(i).padStart(4, "0")}`;
    rows.push({
      group,
      keyring: "app",
      dekVersion: 1,
      revision: 0,
      secretCount: 0,
      wrappedDek: await wrapDek(
        KEKS[`v${version}`],
        { group, keyring: "app" },
        version,
        dek,
      ),
      kek: { kind: "env" as const, version },
      createdAt: 0,
      updatedAt: 0,
    });
  }
  await inComponent(t, async (ctx) => {
    const db = ctx.db as unknown as {
      insert: (table: string, row: unknown) => Promise<unknown>;
    };
    for (const row of rows) await db.insert("groups", row);
  });
}

const reportOf = (r: CheckReport, keyring: string) => {
  const found = r.find((x) => x.keyring === keyring);
  if (found === undefined) throw new Error(`no report for ${keyring}`);
  return found;
};

const stepNames = (r: CheckReport[number]) => r.steps.map((s) => s.step);
const stepOf = (r: CheckReport[number], step: string) =>
  r.steps.find((s) => s.step === step);

describe("check", () => {
  test("env check lists versions and missing-version groups", async () => {
    const { t, secrets, inAction } = setup();
    // 510 groups under version 1 (more than one page), 3 under version 2.
    await seed(t, 510, 1, "lost");
    await seed(t, 3, 2, "kept");

    const all = await inAction((ctx) => secrets.check(ctx, { keyring: "app" }));
    expect(all).toHaveLength(1);
    const ready = reportOf(all, "app");
    expect(ready.kind).toBe("env");
    expect(ready.ok).toBe(true);
    expect(ready.versions).toEqual([1, 2]);
    expect(ready.groupsNeedingMissingVersions).toBe(0);
    expect(stepNames(ready)).toEqual([
      "keks present",
      "versions",
      "round trip",
      "groups",
    ]);
    expect(ready.steps.every((s) => s.ok)).toBe(true);
    expect(stepOf(ready, "versions")?.detail).toContain("1, 2");

    // Version 1 goes away: its groups are counted, across pages.
    vi.stubEnv("SECRETS_KEKS", keks(2, 3));
    const [lost] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "app" }),
    );
    expect(lost?.ok).toBe(false);
    expect(lost?.versions).toEqual([2, 3]);
    expect(lost?.groupsNeedingMissingVersions).toBe(510);
    expect(stepOf(lost as CheckReport[number], "round trip")?.ok).toBe(true);
    const groups = stepOf(lost as CheckReport[number], "groups");
    expect(groups?.ok).toBe(false);
    expect(groups?.detail).toContain("510");

    // An undeclared keyring is refused.
    const refused = await inAction(async (ctx) => {
      try {
        await secrets.check(ctx, { keyring: "nope" });
        return "ok";
      } catch (e) {
        return e instanceof SecretsError ? e.code : "other";
      }
    });
    expect(refused).toBe("invalid_argument");
  });

  test("unset SECRETS_KEKS fails the env keyring only", async () => {
    const { t, secrets, inAction } = setup();
    await seed(t, 4, 1, "g");
    vi.stubEnv("SECRETS_KEKS", "");
    const report = await inAction((ctx) => secrets.check(ctx, {}));
    expect(report.map((r) => r.keyring).sort()).toEqual(["app", "vault"]);

    const app = reportOf(report, "app");
    expect(app.ok).toBe(false);
    expect(app.versions).toEqual([]);
    const present = stepOf(app, "keks present");
    expect(present?.ok).toBe(false);
    expect(present?.detail).toContain("SECRETS_KEKS");
    expect(stepOf(app, "round trip")).toBeUndefined();
    expect(app.groupsNeedingMissingVersions).toBe(4);

    expect(reportOf(report, "vault").ok).toBe(true);
  });

  test("a keyring whose check throws fails alone", async () => {
    const { secrets, inAction } = setup();
    registerProvider("env", {
      ...envProvider,
      check: async () => {
        throw new Error(`boom ${TEST_SECRET}`);
      },
    });
    const report = await inAction((ctx) => secrets.check(ctx, {}));
    const app = reportOf(report, "app");
    expect(app.ok).toBe(false);
    expect(app.kind).toBe("env");
    expect(JSON.stringify(app)).not.toContain(TEST_SECRET);
    expect(reportOf(report, "vault").ok).toBe(true);
  });

  test("kms check passes on the fake", async () => {
    const { fake, secrets, inAction } = setup();
    const [vaultReport] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    const r = vaultReport as CheckReport[number];
    expect(r.keyring).toBe("vault");
    expect(r.kind).toBe("aws-kms");
    expect(r.ok).toBe(true);
    expect(r.causes).toBeUndefined();
    expect(typeof r.latencyMs).toBe("number");
    expect(r.latencyMs).toBeGreaterThanOrEqual(0);
    expect(stepNames(r)).toEqual(KMS_STEPS);
    expect(r.steps.every((s) => s.ok)).toBe(true);
    expect(stepOf(r, "describe key")?.detail).toContain("ENCRYPT_DECRYPT");
    expect(stepOf(r, "describe key")?.detail).toContain("SYMMETRIC_DEFAULT");
    // The keyring's declared key only: a tenant's own key isn't probed.
    expect(JSON.stringify(r)).toMatch(/per-tenant keys are not probed/);

    expect(fake.calls.map((c) => [c.op, c.keyId])).toEqual([
      ["DescribeKey", ARN],
      ["GenerateDataKey", ARN],
      ["Decrypt", ARN],
    ]);
    // The probe is group `cs:check` under the keyring's context.
    expect(fake.calls[1]?.context).toEqual({
      "cs:keyring": "vault",
      "cs:group": "cs:check",
      app: "test",
    });
    expect(fake.calls[2]?.context).toEqual(fake.calls[1]?.context);
    expect(script.calls.map((c) => [c.purpose, c.keyArn, c.keyring])).toEqual([
      ["check", ARN, "vault"],
    ]);
  });

  test("describeKey denied is a note, not a failure", async () => {
    const { secrets, inAction } = setup({
      accessDenied: { DescribeKey: true },
    });
    const [r] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    expect(r?.ok).toBe(true);
    expect(r?.causes).toBeUndefined();
    const describeKey = stepOf(r as CheckReport[number], "describe key");
    expect(describeKey?.ok).toBe(true);
    expect(describeKey?.detail).toContain(
      "DescribeKey not allowed; usage and spec inferred from the round trip",
    );
    expect(stepNames(r as CheckReport[number])).toEqual(KMS_STEPS);
  });

  test("generate denied lists ranked causes", async () => {
    const { secrets, inAction } = setup({
      accessDenied: { GenerateDataKey: true },
    });
    const [r] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    expect(r?.ok).toBe(false);
    const generate = stepOf(r as CheckReport[number], "generate data key");
    expect(generate?.ok).toBe(false);
    expect(generate?.detail).toContain("access_denied");
    expect(generate?.detail).toContain("GenerateDataKey");
    // Ranked, never one diagnosis: the alias ARN first.
    expect(r?.causes?.length).toBeGreaterThan(1);
    expect(r?.causes?.[0]).toMatch(/alias ARN/);
    expect(r?.causes?.join("\n")).toMatch(/kms:GenerateDataKey/);
    // Nothing after the refused step.
    expect(stepNames(r as CheckReport[number])).toEqual(KMS_STEPS.slice(0, 3));
  });

  test("disabled key is key_unavailable", async () => {
    // DescribeKey allowed: it reports the key's state.
    const { secrets, inAction, fake } = setup({ disabledKeys: [ARN] });
    const [r] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    expect(r?.ok).toBe(false);
    const describeKey = stepOf(r as CheckReport[number], "describe key");
    expect(describeKey?.ok).toBe(false);
    expect(describeKey?.detail).toContain("key_unavailable");
    expect(describeKey?.detail).toContain("Disabled");
    expect(fake.calls.map((c) => c.op)).toEqual(["DescribeKey"]);

    // DescribeKey denied: the round trip finds it.
    const denied = setup({
      disabledKeys: [ARN],
      accessDenied: { DescribeKey: true },
    });
    const [d] = await denied.inAction((ctx) =>
      denied.secrets.check(ctx, { keyring: "vault" }),
    );
    expect(d?.ok).toBe(false);
    expect(stepOf(d as CheckReport[number], "describe key")?.ok).toBe(true);
    const generate = stepOf(d as CheckReport[number], "generate data key");
    expect(generate?.ok).toBe(false);
    expect(generate?.detail).toContain("key_unavailable");
  });

  test("check stores nothing but its event", async () => {
    const { t, secrets, inAction } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, { group: "g", name: "a", value: "v", keyring: "app" }),
    );
    const before = await tables(t);
    await inAction((ctx) => secrets.check(ctx, {}));
    const after = await tables(t);
    for (const table of TABLES) {
      if (table === "events") continue;
      expect(after[table], table).toEqual(before[table]);
    }
    expect(after.events?.slice(0, before.events?.length)).toEqual(
      before.events,
    );
    const added = (after.events ?? [])
      .slice(before.events?.length)
      .map(({ _id, _creationTime, at, ...rest }) => {
        expect(typeof at).toBe("number");
        return rest;
      });
    expect(added).toEqual(
      expect.arrayContaining([
        { kind: "check", keyring: "app" },
        { kind: "check", keyring: "vault" },
      ]),
    );
    expect(added).toHaveLength(2);
  });

  test("check details carry no credentials or key bytes", async () => {
    const app = testApp();
    const fake = createFakeKms({ keys: [ARN] });
    // Decrypt is refused with a message echoing the credentials and the
    // data key GenerateDataKey answered with.
    let dek = "";
    const echo: typeof fetch = async (input, init) => {
      const req = new Request(input, init);
      const op = req.headers.get("x-amz-target");
      if (op === "TrentService.Decrypt") {
        return new Response(
          JSON.stringify({
            __type: "AccessDeniedException",
            Message: `denied ${TEST_KEY_ID} ${TEST_SECRET} ${dek}`,
          }),
          { status: 400 },
        );
      }
      const res = await fake.fetch(req);
      const body = (await res.clone().json()) as { Plaintext?: string };
      if (body.Plaintext !== undefined) dek = body.Plaintext;
      return res;
    };
    registerProvider(
      "aws-kms",
      createKmsProvider({ fetch: echo, random: () => 0 }),
    );
    const secrets = client(app.component);
    const report = await app.inAction((ctx) => secrets.check(ctx, {}));
    const r = reportOf(report, "vault");
    expect(r.ok).toBe(false);
    expect(stepOf(r, "decrypt (pinned)")?.ok).toBe(false);
    expect(dek).not.toBe("");
    const text = JSON.stringify(report);
    expect(text).not.toContain(TEST_KEY_ID);
    expect(text).not.toContain(TEST_SECRET);
    expect(text).not.toContain(dek);
    for (const k of Object.values(KEKS)) {
      expect(text).not.toContain(toBase64(k));
    }
    const { events } = await tables(app.t);
    const kept = JSON.stringify(events);
    expect(kept).not.toContain(TEST_SECRET);
    expect(kept).not.toContain(dek);
  });

  test("disabled key counts the groups on it", async () => {
    const { t, fake, secrets, inAction } = setup({ keys: [ARN, OLD_ARN] });
    for (const group of ["a", "b", "c"]) {
      await inAction((ctx) =>
        secrets.put(ctx, { group, name: "n", value: "v", keyring: "vault" }),
      );
    }
    // A group pinned to an older key of the keyring is not probed.
    await inComponent(t, async (ctx) => {
      const db = ctx.db as unknown as {
        insert: (table: string, row: unknown) => Promise<unknown>;
      };
      await db.insert("groups", {
        group: "old",
        keyring: "vault",
        dekVersion: 1,
        revision: 0,
        secretCount: 0,
        wrappedDek: "AAAA",
        kek: { kind: "aws-kms", keyArn: OLD_ARN },
        createdAt: 0,
        updatedAt: 0,
      });
    });

    // The key is fine: no count.
    const [fine] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    expect(fine?.ok).toBe(true);
    expect(fine?.groupsNeedingMissingVersions).toBeUndefined();
    expect(stepNames(fine as CheckReport[number])).toEqual(KMS_STEPS);

    const expectCounted = (r: CheckReport[number] | undefined, why: string) => {
      expect(r?.ok, why).toBe(false);
      expect(r?.groupsNeedingMissingVersions, why).toBe(3);
      const groups = stepOf(r as CheckReport[number], "groups");
      expect(groups?.ok, why).toBe(false);
      expect(groups?.detail, why).toContain("3 groups");
    };
    const checkVault = async () =>
      (await inAction((ctx) => secrets.check(ctx, { keyring: "vault" })))[0];

    // Found by DescribeKey: disabled, then pending deletion.
    fake.disableKey(ARN);
    expectCounted(await checkVault(), "disabled");
    fake.scheduleKeyDeletion(ARN);
    expectCounted(await checkVault(), "pending deletion");

    // DescribeKey refused: GenerateDataKey finds the key disabled.
    install(
      createFakeKms({
        keys: [ARN],
        disabledKeys: [ARN],
        accessDenied: { DescribeKey: true },
      }),
    );
    const viaGenerate = await checkVault();
    expect(stepOf(viaGenerate as CheckReport[number], "describe key")?.ok).toBe(
      true,
    );
    expectCounted(viaGenerate, "generate");
  });

  test("a key found unavailable at the pinned decrypt counts the groups on it", async () => {
    const { t, fake, secrets, inAction } = setup();
    for (const group of ["a", "b"]) {
      await inAction((ctx) =>
        secrets.put(ctx, { group, name: "n", value: "v", keyring: "vault" }),
      );
    }
    await seed(t, 1, 1, "env");
    // The key is disabled between the probe's GenerateDataKey and its
    // pinned Decrypt: DescribeKey and GenerateDataKey pass, Decrypt fails.
    registerProvider(
      "aws-kms",
      createKmsProvider({
        fetch: async (input, init) => {
          const reply = await fake.fetch(input, init);
          if (fake.calls.at(-1)?.op === "GenerateDataKey") {
            fake.disableKey(ARN);
          }
          return reply;
        },
        random: () => 0,
      }),
    );
    const [r] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    if (r === undefined) throw new Error("no report");
    expect(r.ok).toBe(false);
    expect(stepOf(r, "generate data key")?.ok).toBe(true);
    const pinned = stepOf(r, "decrypt (pinned)");
    expect(pinned?.ok).toBe(false);
    expect(pinned?.detail).toContain("key_unavailable");
    // The two groups on the key, not the env group.
    expect(r.groupsNeedingMissingVersions).toBe(2);
    expect(stepOf(r, "groups")?.detail).toContain("2 groups");
  });

  test("pending deletion is key_unavailable", async () => {
    const { fake, secrets, inAction } = setup();
    fake.scheduleKeyDeletion(ARN);
    const [r] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    const describeKey = stepOf(r as CheckReport[number], "describe key");
    expect(describeKey?.ok).toBe(false);
    expect(describeKey?.detail).toContain("key_unavailable");
    expect(describeKey?.detail).toContain("PendingDeletion");
  });

  test("a multi-Region key in KeyState Updating passes, its groups not counted", async () => {
    // KMS puts a multi-Region key in `Updating` while its primary Region
    // changes; it stays usable throughout.
    const { secrets, inAction } = setup({
      describeKey: { KeyState: "Updating" },
    });
    for (const group of ["a", "b"]) {
      await inAction((ctx) =>
        secrets.put(ctx, { group, name: "n", value: "v", keyring: "vault" }),
      );
    }
    const [r] = await inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    if (r === undefined) throw new Error("no report");
    expect(r.ok).toBe(true);
    expect(stepNames(r)).toEqual(KMS_STEPS);
    expect(stepOf(r, "describe key")).toEqual({
      step: "describe key",
      ok: true,
      detail: `${ARN}: Updating, ENCRYPT_DECRYPT, SYMMETRIC_DEFAULT`,
    });
    expect(r.groupsNeedingMissingVersions).toBeUndefined();
  });

  test("wrong key usage or spec is key_unavailable", async () => {
    for (const describeKey of [
      { KeyUsage: "SIGN_VERIFY" },
      { KeySpec: "RSA_2048" },
      { KeyState: "PendingImport" },
    ]) {
      const { secrets, inAction } = setup({ describeKey });
      const [r] = await inAction((ctx) =>
        secrets.check(ctx, { keyring: "vault" }),
      );
      expect(r?.ok).toBe(false);
      const step = stepOf(r as CheckReport[number], "describe key");
      expect(step?.ok).toBe(false);
      expect(step?.detail).toContain("key_unavailable");
      expect(step?.detail).toContain(Object.values(describeKey)[0]);
    }
  });

  test("a credentials refusal at DescribeKey fails, with causes", async () => {
    const app = testApp();
    const fake = createFakeKms({ keys: [ARN] });
    const refuse: typeof fetch = async (input, init) => {
      const req = new Request(input, init);
      if (req.headers.get("x-amz-target") === "TrentService.DescribeKey") {
        return new Response(
          JSON.stringify({
            __type: "UnrecognizedClientException",
            message: "The security token included in the request is invalid.",
          }),
          { status: 400 },
        );
      }
      return await fake.fetch(req);
    };
    registerProvider(
      "aws-kms",
      createKmsProvider({ fetch: refuse, random: () => 0 }),
    );
    const secrets = client(app.component);
    const [r] = await app.inAction((ctx) =>
      secrets.check(ctx, { keyring: "vault" }),
    );
    expect(r?.ok).toBe(false);
    const step = stepOf(r as CheckReport[number], "describe key");
    expect(step?.ok).toBe(false);
    expect(step?.detail).toContain("access_denied");
    expect(r?.causes?.[0]).toMatch(/access key id/);
  });

  test("a throw while counting fails that keyring alone, with its event", async () => {
    const { t, secrets, inAction } = setup();
    await seed(t, 2, 1, "g");
    registerProvider("env", {
      ...envProvider,
      missing: () => {
        throw new Error(`boom ${TEST_SECRET}`);
      },
    });
    const report = await inAction((ctx) => secrets.check(ctx, {}));
    const app = reportOf(report, "app");
    expect(app.ok).toBe(false);
    expect(JSON.stringify(app)).not.toContain(TEST_SECRET);
    expect(reportOf(report, "vault").ok).toBe(true);
    const { events } = await tables(t);
    expect(
      (events ?? []).filter((e) => e.kind === "check").map((e) => e.keyring),
    ).toEqual(expect.arrayContaining(["app", "vault"]));
  });
});
