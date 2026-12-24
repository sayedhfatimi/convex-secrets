/// <reference types="vite/client" />
import type { GenericMutationCtx } from "convex/server";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import {
  type CredentialsCall,
  script,
  TEST_KEY_ID,
  TEST_SECRET,
} from "../../test/app/script.js";
import {
  credentialsAction,
  credentialsQuery,
  testApp,
} from "../../test/app.js";
import { Secrets } from "../client/index.js";
import { toBase64 } from "../crypto/bytes.js";
import {
  createFakeKms,
  type FakeKms,
  type FakeKmsOptions,
  fakeKmsProvider,
} from "../providers/fake-kms.js";
import { registerProvider, resetProviders } from "../providers/registry.js";
import type { KeyringDecl } from "../shared/convexTypes.js";
import { SecretsError } from "../shared/errors.js";

/**
 * Secrets on KMS keyrings, through the real KMS provider over the fake KMS's
 * `fetch`, with credentials from the test app's handles (real handle calls).
 */

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const NEXT_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/0987dcba-09fe-87dc-65ba-ab0987654321";
const TENANT_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef";
const OTHER_TENANT_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/mrk-fedcba9876543210fedcba9876543210";
const SESSION = "test-session-token-do-not-leak-91c3";
/** A value no table (but its ciphertext), error or log may hold. */
const PLAINTEXT = "plaintext-sentinel-7f3a91-do-not-store";

const ref = { tenant: "t1", group: "user:abc" };

const CONSOLE = ["log", "info", "warn", "error", "debug", "trace"] as const;

beforeEach(() => {
  // An env keyring alongside, so the env provider has its KEKs.
  vi.stubEnv(
    "SECRETS_KEKS",
    `app:1:${toBase64(crypto.getRandomValues(new Uint8Array(32)))}`,
  );
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetProviders();
});

const kms = (
  keyId: string,
  credentials: Extract<KeyringDecl, { kek: "aws-kms" }>["credentials"] = {
    query: credentialsQuery,
  },
): KeyringDecl => ({ kek: "aws-kms", keyId, credentials });

/** A client whose keyring `vault` is KMS (key `keyId`, the query handle). */
const client = (
  component: ReturnType<typeof testApp>["component"],
  keyId = ARN,
) =>
  new Secrets(component, {
    keyrings: {
      app: { kek: "env" },
      vault: kms(keyId),
      jobs: kms(keyId, { action: credentialsAction }),
    },
  });

/**
 * The test app, a fake KMS holding the test keys installed as the
 * `"aws-kms"` provider (with no jitter, so a retry's wait is 0 ms), and a
 * client on it.
 */
function setup(options: FakeKmsOptions = {}) {
  const app = testApp();
  const fake = createFakeKms({
    keys: [ARN, NEXT_ARN, TENANT_ARN, OTHER_TENANT_ARN],
    ...options,
  });
  install(fake);
  return { ...app, fake, secrets: client(app.component) };
}

function install(fake: FakeKms): void {
  registerProvider("aws-kms", fakeKmsProvider(fake, { random: () => 0 }));
}

/**
 * Everything a logged or thrown value carries, as text: an `Error`'s name,
 * message, stack, own fields and cause (recursively), which
 * `JSON.stringify` alone drops; anything else as JSON, else `String`.
 */
function flatten(a: unknown, seen = new Set<unknown>()): string {
  if (a instanceof Error) {
    if (seen.has(a)) return "";
    seen.add(a);
    let own: string;
    try {
      own = JSON.stringify({ ...a });
    } catch {
      own = String(Object.keys(a));
    }
    return JSON.stringify({
      name: a.name,
      message: a.message,
      stack: a.stack,
      own,
      cause: a.cause === undefined ? undefined : flatten(a.cause, seen),
    });
  }
  try {
    return JSON.stringify(a) ?? String(a);
  } catch {
    return String(a);
  }
}

/** A failure as plain data an app function can return, or `ok`. */
type Outcome = {
  code: string;
  message: string;
  keyring?: string;
  tenant?: string;
  group?: string;
  causes?: string[];
  /** The thrown error itself, flattened. */
  raw?: string;
};

async function outcome(p: Promise<unknown>): Promise<Outcome> {
  try {
    await p;
    return { code: "ok", message: "" };
  } catch (e) {
    if (!(e instanceof SecretsError)) throw e;
    return {
      code: e.code,
      message: e.message,
      ...(e.keyring === undefined ? {} : { keyring: e.keyring }),
      ...(e.tenant === undefined ? {} : { tenant: e.tenant }),
      ...(e.group === undefined ? {} : { group: e.group }),
      ...(e.causes === undefined ? {} : { causes: e.causes }),
      raw: flatten(e),
    };
  }
}

/** Every row of the component's tables. */
async function tables(t: ReturnType<typeof testApp>["t"]) {
  const inComponent = (
    t as unknown as {
      runInComponent: <T>(
        path: string,
        fn: (ctx: GenericMutationCtx<never>) => Promise<T>,
      ) => Promise<T>;
    }
  ).runInComponent;
  return await inComponent("secrets", async (ctx) => {
    const db = ctx.db as unknown as {
      query: (table: string) => { collect: () => Promise<unknown[]> };
    };
    return {
      configs: await db.query("configs").collect(),
      groups: (await db.query("groups").collect()) as {
        tenant?: string;
        group: string;
        keyring: string;
        kek: { kind: string; keyArn?: string };
      }[],
      secrets: await db.query("secrets").collect(),
      events: (await db.query("events").collect()) as {
        kind: string;
        keyring?: string;
      }[],
      jobs: await db.query("jobs").collect(),
    };
  });
}

const keyArnOf = async (
  t: ReturnType<typeof testApp>["t"],
  tenant: string | undefined,
  group: string,
) =>
  (await tables(t)).groups.find((g) => g.tenant === tenant && g.group === group)
    ?.kek;

const ops = (fake: FakeKms) => fake.calls.map((c) => [c.op, c.keyId]);

describe("secrets on KMS keyrings", () => {
  test("kms put and get in actions", async () => {
    const { t, fake, secrets, inAction } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, {
        ...ref,
        name: "api-key",
        value: "k-1",
        keyring: "vault",
      }),
    );
    // The new group's DEK came from GenerateDataKey and sealed the value as
    // is: no Decrypt.
    expect(ops(fake)).toEqual([["GenerateDataKey", ARN]]);
    expect(fake.calls[0]?.context).toEqual({
      "cs:keyring": "vault",
      "cs:group": ref.group,
      "cs:tenant": ref.tenant,
    });
    expect(await keyArnOf(t, ref.tenant, ref.group)).toEqual({
      kind: "aws-kms",
      keyArn: ARN,
    });

    const read = await inAction(async (ctx) => {
      await secrets.put(ctx, { ...ref, name: "api-secret", value: "s-1" });
      return {
        key: await secrets.get(ctx, { ...ref, name: "api-key" }),
        secret: await secrets.getOrThrow(ctx, { ...ref, name: "api-secret" }),
        missing: await secrets.get(ctx, { ...ref, name: "nope" }),
      };
    });
    expect(read.key).toEqual({
      ok: true,
      value: "k-1",
      updatedAt: expect.any(Number),
    });
    expect(read.secret).toBe("s-1");
    expect(read.missing).toEqual({ ok: false, reason: "not_found" });
    // Each read and the second put unwrapped by the stored ARN; a missing
    // secret asked KMS nothing.
    expect(ops(fake)).toEqual([
      ["GenerateDataKey", ARN],
      ["Decrypt", ARN],
      ["Decrypt", ARN],
      ["Decrypt", ARN],
    ]);
    const { groups, secrets: rows, events } = await tables(t);
    expect(groups).toHaveLength(1);
    expect(rows).toHaveLength(2);
    expect(events.map((e) => [e.kind, e.keyring])).toEqual([
      ["group_created", "vault"],
      ["put", "vault"],
      ["put", "vault"],
    ]);
    // A group created on its own, then listed and deleted from a mutation
    // (no key needed).
    expect(
      await inAction((ctx) =>
        secrets.createGroup(ctx, { group: "shared", keyring: "jobs" }),
      ),
    ).toEqual({ created: true, dekVersion: 1 });
    const listed = await inAction(async (ctx) =>
      (await secrets.list(ctx, ref)).map((s) => s.name),
    );
    expect(listed).toEqual(["api-key", "api-secret"]);
  });

  test("kms get from query is wrong_context", async () => {
    const { fake, secrets, inAction, inMutation, inQuery } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, {
        ...ref,
        name: "api-key",
        value: "k-1",
        keyring: "vault",
      }),
    );
    const kmsCalls = fake.calls.length;
    const asked = script.calls.length;
    const viaQuery = await inQuery((ctx) =>
      outcome(secrets.get(ctx, { ...ref, name: "api-key" })),
    );
    const viaMutation = await inMutation((ctx) =>
      outcome(secrets.getOrThrow(ctx, { ...ref, name: "api-key" })),
    );
    for (const o of [viaQuery, viaMutation]) {
      expect(o.code).toBe("wrong_context");
      expect(o.keyring).toBe("vault");
      expect(o.tenant).toBe(ref.tenant);
      expect(o.group).toBe(ref.group);
      expect(o.message).toContain("action");
    }
    // Refused before anything: no KMS call, no credentials asked.
    expect(fake.calls).toHaveLength(kmsCalls);
    expect(script.calls).toHaveLength(asked);
    // Listing needs no key, so a query may.
    expect(
      (await inQuery((ctx) => secrets.list(ctx, ref))).map((s) => s.name),
    ).toEqual(["api-key"]);
  });

  test("kms put from mutation is wrong_context", async () => {
    const { t, fake, secrets, inAction, inMutation } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, {
        ...ref,
        name: "api-key",
        value: "k-1",
        keyring: "vault",
      }),
    );
    const kmsCalls = fake.calls.length;
    const asked = script.calls.length;
    const before = await tables(t);
    const tried = await inMutation(async (ctx) => [
      // Into the existing group.
      await outcome(
        secrets.put(ctx, { ...ref, name: "api-key", value: "k-2" }),
      ),
      await outcome(
        secrets.put(ctx, { ...ref, name: "new", value: "v", keyring: "vault" }),
      ),
      // Into a missing one: creating it makes a DEK, so an action.
      await outcome(
        secrets.put(ctx, {
          tenant: "t2",
          group: "g",
          name: "a",
          value: "v",
          keyring: "vault",
        }),
      ),
    ]);
    expect(tried.map((o) => o.code)).toEqual([
      "wrong_context",
      "wrong_context",
      "wrong_context",
    ]);
    expect(tried[0]?.keyring).toBe("vault");
    expect(fake.calls).toHaveLength(kmsCalls);
    expect(script.calls).toHaveLength(asked);
    // Nothing written.
    expect(await tables(t)).toEqual(before);
    expect(
      await inAction((ctx) =>
        secrets.getOrThrow(ctx, { ...ref, name: "api-key" }),
      ),
    ).toBe("k-1");
  });

  test("changed keyId still reads old groups by stored arn", async () => {
    const { t, fake, secrets, component, inAction } = setup();
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "old", keyring: "vault" }),
    );
    // The app now declares another key for the same keyring.
    const moved = client(component, NEXT_ARN);
    fake.calls.length = 0;
    script.calls = [];
    const read = await inAction(async (ctx) => {
      const got = await moved.getOrThrow(ctx, { ...ref, name: "a" });
      // A put into the old group stays under its DEK and stored key.
      await moved.put(ctx, { ...ref, name: "b", value: "also-old" });
      await moved.put(ctx, {
        tenant: "t2",
        group: ref.group,
        name: "a",
        value: "new",
        keyring: "vault",
      });
      return {
        got,
        b: await moved.getOrThrow(ctx, { ...ref, name: "b" }),
        fresh: await moved.getOrThrow(ctx, {
          tenant: "t2",
          group: ref.group,
          name: "a",
        }),
      };
    });
    expect(read).toEqual({ got: "old", b: "also-old", fresh: "new" });
    // The callback was asked about the key that wrapped each group: the old
    // stored ARN for the old group, never the newly declared one.
    expect(script.calls.map((c) => [c.purpose, c.keyArn, c.tenant])).toEqual([
      ["unwrap", ARN, ref.tenant],
      ["unwrap", ARN, ref.tenant],
      ["generate", NEXT_ARN, "t2"],
      ["unwrap", ARN, ref.tenant],
      ["unwrap", NEXT_ARN, "t2"],
    ]);
    expect(ops(fake)).toEqual([
      ["Decrypt", ARN],
      ["Decrypt", ARN],
      ["GenerateDataKey", NEXT_ARN],
      ["Decrypt", ARN],
      ["Decrypt", NEXT_ARN],
    ]);
    expect((await keyArnOf(t, ref.tenant, ref.group))?.keyArn).toBe(ARN);
    expect((await keyArnOf(t, "t2", ref.group))?.keyArn).toBe(NEXT_ARN);
    // The old key disabled: the old group can't be read (it never falls
    // back to the declared key), the new one still can.
    fake.disableKey(ARN);
    const after = await inAction(async (ctx) => ({
      old: await outcome(moved.get(ctx, { ...ref, name: "a" })),
      fresh: await moved.getOrThrow(ctx, {
        tenant: "t2",
        group: ref.group,
        name: "a",
      }),
    }));
    expect(after.old.code).toBe("key_unavailable");
    expect(after.old.keyring).toBe("vault");
    expect(after.fresh).toBe("new");
  });

  test("per-tenant keyArn from credentials used for new groups only", async () => {
    const { t, fake, secrets, inAction } = setup();
    // An existing group of t1, made before the tenant had its own key.
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v1", keyring: "vault" }),
    );
    const tenantKeys: Record<string, string> = {
      t1: TENANT_ARN,
      t2: OTHER_TENANT_ARN,
    };
    script.respond = (call) => ({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
      ...(call.tenant !== undefined && call.tenant in tenantKeys
        ? { keyArn: tenantKeys[call.tenant] }
        : {}),
    });
    fake.calls.length = 0;
    const read = await inAction(async (ctx) => {
      // The existing group: unwrapped by its stored ARN, written under its DEK.
      await secrets.put(ctx, { ...ref, name: "b", value: "v2" });
      // New groups: under each tenant's key, or the keyring's.
      await secrets.put(ctx, {
        tenant: "t1",
        group: "other",
        name: "a",
        value: "t1-own",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        tenant: "t2",
        group: ref.group,
        name: "a",
        value: "t2-own",
        keyring: "vault",
      });
      await secrets.put(ctx, {
        tenant: "t3",
        group: ref.group,
        name: "a",
        value: "t3-shared",
        keyring: "vault",
      });
      return [
        await secrets.getOrThrow(ctx, { ...ref, name: "a" }),
        await secrets.getOrThrow(ctx, { ...ref, name: "b" }),
        await secrets.getOrThrow(ctx, {
          tenant: "t1",
          group: "other",
          name: "a",
        }),
        await secrets.getOrThrow(ctx, {
          tenant: "t2",
          group: ref.group,
          name: "a",
        }),
        await secrets.getOrThrow(ctx, {
          tenant: "t3",
          group: ref.group,
          name: "a",
        }),
      ];
    });
    expect(read).toEqual(["v1", "v2", "t1-own", "t2-own", "t3-shared"]);
    expect((await keyArnOf(t, "t1", ref.group))?.keyArn).toBe(ARN);
    expect((await keyArnOf(t, "t1", "other"))?.keyArn).toBe(TENANT_ARN);
    expect((await keyArnOf(t, "t2", ref.group))?.keyArn).toBe(OTHER_TENANT_ARN);
    expect((await keyArnOf(t, "t3", ref.group))?.keyArn).toBe(ARN);
    expect(ops(fake)).toEqual([
      ["Decrypt", ARN],
      ["GenerateDataKey", TENANT_ARN],
      ["GenerateDataKey", OTHER_TENANT_ARN],
      ["GenerateDataKey", ARN],
      ["Decrypt", ARN],
      ["Decrypt", ARN],
      ["Decrypt", TENANT_ARN],
      ["Decrypt", OTHER_TENANT_ARN],
      ["Decrypt", ARN],
    ]);
  });

  test("credentials asked with purpose and keyArn", async () => {
    const { secrets, inAction } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v",
        keyring: "vault",
      });
      await secrets.get(ctx, { ...ref, name: "a" });
      await secrets.createGroup(ctx, { group: "shared", keyring: "jobs" });
      await secrets.put(ctx, { group: "shared", name: "a", value: "v" });
    });
    const expected: CredentialsCall[] = [
      {
        keyring: "vault",
        purpose: "generate",
        keyArn: ARN,
        tenant: ref.tenant,
        via: "query",
      },
      {
        keyring: "vault",
        purpose: "unwrap",
        keyArn: ARN,
        tenant: ref.tenant,
        via: "query",
      },
      { keyring: "jobs", purpose: "generate", keyArn: ARN, via: "action" },
      { keyring: "jobs", purpose: "unwrap", keyArn: ARN, via: "action" },
    ];
    expect(script.calls).toEqual(expected);
  });

  test("access denied surfaces causes", async () => {
    const { fake, secrets, inAction } = setup({
      accessDenied: { GenerateDataKey: true },
    });
    const created = await inAction((ctx) =>
      outcome(
        secrets.put(ctx, { ...ref, name: "a", value: "v", keyring: "vault" }),
      ),
    );
    expect(created.code).toBe("access_denied");
    expect(created.keyring).toBe("vault");
    expect(created.tenant).toBe(ref.tenant);
    expect(created.group).toBe(ref.group);
    expect(created.message).toContain("GenerateDataKey");
    expect(created.causes?.length).toBeGreaterThan(0);
    expect(created.causes?.every((c) => typeof c === "string")).toBe(true);
    // Never retried.
    expect(ops(fake)).toEqual([["GenerateDataKey", ARN]]);

    // Reading a group whose Decrypt is refused: the same, on the read path.
    const allowed = createFakeKms({ keys: [ARN] });
    install(allowed);
    await inAction((ctx) =>
      secrets.put(ctx, { ...ref, name: "a", value: "v", keyring: "vault" }),
    );
    // A fake that refuses Decrypt before it looks at the key.
    install(createFakeKms({ accessDenied: { Decrypt: true } }));
    const read = await inAction((ctx) =>
      outcome(secrets.get(ctx, { ...ref, name: "a" })),
    );
    expect(read.code).toBe("access_denied");
    expect(read.message).toContain("Decrypt");
    expect(read.causes?.length).toBeGreaterThan(0);
  });

  test("throttled once then succeeds", async () => {
    const { fake, secrets, inAction } = setup({
      throttleOnce: ["GenerateDataKey", "Decrypt"],
    });
    const started = Date.now();
    const got = await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v",
        keyring: "vault",
      });
      return await secrets.getOrThrow(ctx, { ...ref, name: "a" });
    });
    expect(got).toBe("v");
    expect(ops(fake)).toEqual([
      ["GenerateDataKey", ARN],
      ["GenerateDataKey", ARN],
      ["Decrypt", ARN],
      ["Decrypt", ARN],
    ]);
    // No jitter: the waits were 0 ms.
    expect(Date.now() - started).toBeLessThan(1000);
  });

  test("no credential in events, errors or logs", async () => {
    const logs = CONSOLE.map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    );
    const { t, fake, secrets, inAction } = setup({
      throttleOnce: ["Decrypt"],
    });
    script.respond = () => ({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
      sessionToken: SESSION,
    });
    const errors: Outcome[] = [];
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: PLAINTEXT,
        keyring: "vault",
      });
      await secrets.get(ctx, { ...ref, name: "a" });
      await secrets.createGroup(ctx, { group: "shared", keyring: "jobs" });
    });
    // Failures of every kind the action path has.
    fake.disableKey(ARN);
    errors.push(
      await inAction((ctx) => outcome(secrets.get(ctx, { ...ref, name: "a" }))),
    );
    fake.enableKey(ARN);
    install(createFakeKms({ accessDenied: { Decrypt: true } }));
    errors.push(
      await inAction((ctx) => outcome(secrets.get(ctx, { ...ref, name: "a" }))),
    );
    install(
      createFakeKms({ keys: [ARN], accessDenied: { GenerateDataKey: true } }),
    );
    errors.push(
      await inAction((ctx) =>
        outcome(
          secrets.put(ctx, {
            tenant: "t2",
            group: "g",
            name: "a",
            value: PLAINTEXT,
            keyring: "vault",
          }),
        ),
      ),
    );
    script.respond = () => {
      throw new Error(`boom ${TEST_SECRET} ${SESSION}`);
    };
    errors.push(
      await inAction((ctx) => outcome(secrets.get(ctx, { ...ref, name: "a" }))),
    );
    expect(errors.map((e) => e.code)).toEqual([
      "key_unavailable",
      "access_denied",
      "access_denied",
      "credentials_failed",
    ]);

    // Every row, but a secret's ciphertext (the one place the value is,
    // sealed); every error as returned and as thrown; every logged argument.
    const rows = await tables(t);
    expect(rows.secrets.length).toBeGreaterThan(0);
    const seen = JSON.stringify({
      tables: {
        ...rows,
        secrets: rows.secrets.map((r) => {
          const { ciphertext: _sealed, ...rest } = r as {
            ciphertext: string;
          };
          return rest;
        }),
      },
      errors,
      logs: logs.map((l) =>
        l.mock.calls.map((args) => args.map((a) => flatten(a))),
      ),
    });
    for (const secret of [TEST_KEY_ID, TEST_SECRET, SESSION, PLAINTEXT]) {
      expect(seen).not.toContain(secret);
    }
    expect(errors.every((e) => e.raw !== undefined)).toBe(true);
  });
});
