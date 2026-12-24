/// <reference types="vite/client" />
import type { GenericMutationCtx } from "convex/server";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { script, TEST_KEY_ID, TEST_SECRET } from "../../test/app/script.js";
import { credentialsQuery, testApp } from "../../test/app.js";
import { Secrets } from "../client/index.js";
import { fromBase64, toBase64 } from "../crypto/bytes.js";
import { openSealed } from "../envelope.js";
import { createFakeKms, fakeKmsProvider } from "../providers/fake-kms.js";
import { registerProvider, resetProviders } from "../providers/registry.js";
import { SecretsError } from "../shared/errors.js";

/** Releasing a group's DEK, and the sealed records a worker opens with it. */

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const key = () => toBase64(crypto.getRandomValues(new Uint8Array(32)));
const ref = { tenant: "t1", group: "user:abc" };

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", `app:1:${key()},worker:1:${key()}`);
});
afterEach(() => {
  vi.unstubAllEnvs();
  resetProviders();
});

/**
 * The test app with a fake KMS, and a client on env keyrings `app` (not
 * releasable) and `worker` (releasable), and KMS keyrings `vault` (not
 * releasable) and `bot` (releasable).
 */
function setup() {
  const app = testApp();
  const fake = createFakeKms({ keys: [ARN] });
  registerProvider("aws-kms", fakeKmsProvider(fake, { random: () => 0 }));
  const credentials = { query: credentialsQuery };
  const secrets = new Secrets(app.component, {
    keyrings: {
      app: { kek: "env" },
      worker: { kek: "env", releasable: true },
      vault: { kek: "aws-kms", keyId: ARN, credentials },
      bot: { kek: "aws-kms", keyId: ARN, credentials, releasable: true },
    },
  });
  return { ...app, fake, secrets };
}

async function outcome(p: Promise<unknown>): Promise<{
  code: string;
  message: string;
  keyring?: string;
  group?: string;
}> {
  try {
    await p;
    return { code: "ok", message: "" };
  } catch (e) {
    if (!(e instanceof SecretsError)) throw e;
    return {
      code: e.code,
      message: e.message,
      ...(e.keyring === undefined ? {} : { keyring: e.keyring }),
      ...(e.group === undefined ? {} : { group: e.group }),
    };
  }
}

/** The component's events. */
async function events(t: ReturnType<typeof testApp>["t"]) {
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
    return (await db.query("events").collect()) as {
      kind: string;
      tenant?: string;
      group?: string;
      keyring?: string;
      purpose?: string;
    }[];
  });
}

describe("releasing a key", () => {
  test("release refused on a non-releasable keyring", async () => {
    const { t, fake, secrets, inAction } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, { ...ref, name: "a", value: "v", keyring: "app" });
      await secrets.put(ctx, {
        tenant: "t2",
        group: "g",
        name: "a",
        value: "v",
        keyring: "vault",
      });
    });
    const kmsCalls = fake.calls.length;
    const asked = script.calls.length;
    const refused = await inAction(async (ctx) => [
      await outcome(secrets.releaseKey(ctx, { ...ref, purpose: "boot" })),
      await outcome(
        secrets.releaseKey(ctx, { tenant: "t2", group: "g", purpose: "boot" }),
      ),
    ]);
    for (const [i, keyring] of ["app", "vault"].entries()) {
      expect(refused[i]?.code).toBe("release_refused");
      expect(refused[i]?.keyring).toBe(keyring);
      expect(refused[i]?.message).toContain(keyring);
    }
    // Refused before any key was touched, and nothing recorded.
    expect(fake.calls).toHaveLength(kmsCalls);
    expect(script.calls).toHaveLength(asked);
    expect((await events(t)).map((e) => e.kind)).not.toContain("key_released");
    // A missing group is not_found.
    const missing = await inAction((ctx) =>
      outcome(secrets.releaseKey(ctx, { group: "nope", purpose: "boot" })),
    );
    expect(missing.code).toBe("not_found");
  });

  test("release records an event with purpose", async () => {
    const { t, fake, secrets, inAction } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "a",
        value: "v",
        keyring: "worker",
      });
      await secrets.put(ctx, {
        tenant: "t2",
        group: "bot",
        name: "a",
        value: "v",
        keyring: "bot",
      });
    });
    script.calls = [];
    fake.calls.length = 0;
    const released = await inAction(async (ctx) => [
      await secrets.releaseKey(ctx, { ...ref, purpose: "worker boot" }),
      await secrets.releaseKey(ctx, {
        tenant: "t2",
        group: "bot",
        purpose: "bot enrolment",
      }),
    ]);
    for (const r of released) {
      expect(r.dekVersion).toBe(1);
      expect(r.formatVersion).toBe(1);
      expect(fromBase64(r.dek)).toHaveLength(32);
    }
    const recorded = (await events(t)).filter((e) => e.kind === "key_released");
    expect(recorded).toEqual([
      expect.objectContaining({
        ...ref,
        keyring: "worker",
        purpose: "worker boot",
      }),
      expect.objectContaining({
        tenant: "t2",
        group: "bot",
        keyring: "bot",
        purpose: "bot enrolment",
      }),
    ]);
    // The KMS key was unwrapped by its stored ARN, the credentials asked
    // with purpose `release`.
    expect(fake.calls.map((c) => [c.op, c.keyId])).toEqual([["Decrypt", ARN]]);
    expect(script.calls.map((c) => [c.keyring, c.purpose, c.keyArn])).toEqual([
      ["bot", "release", ARN],
    ]);
    // No key material in an event.
    const seen = JSON.stringify(await events(t));
    for (const r of released) expect(seen).not.toContain(r.dek);
    expect(seen).not.toContain(TEST_SECRET);
    expect(seen).not.toContain(TEST_KEY_ID);
    // A purpose is an identifier: empty or control characters refused.
    const bad = await inAction((ctx) =>
      outcome(secrets.releaseKey(ctx, { ...ref, purpose: "" })),
    );
    expect(bad.code).toBe("invalid_argument");
  });

  test("released dek opens sealed records with the envelope package", async () => {
    const { secrets, inAction, inQuery } = setup();
    await inAction(async (ctx) => {
      await secrets.put(ctx, {
        ...ref,
        name: "bybit-key",
        value: "k-1",
        keyring: "worker",
      });
      await secrets.put(ctx, { ...ref, name: "bybit-secret", value: "s-1" });
      await secrets.put(ctx, {
        tenant: "t2",
        group: "bot",
        name: "a",
        value: "kms-value",
        keyring: "bot",
      });
    });
    const released = await inAction((ctx) =>
      secrets.releaseKey(ctx, { ...ref, purpose: "worker" }),
    );
    const sealed = await inQuery((ctx) => secrets.sealed(ctx, ref));
    expect(sealed).toEqual({
      ...ref,
      formatVersion: 1,
      dekVersion: 1,
      secrets: [
        {
          name: "bybit-key",
          ciphertext: expect.any(String),
          updatedAt: expect.any(Number),
        },
        {
          name: "bybit-secret",
          ciphertext: expect.any(String),
          updatedAt: expect.any(Number),
        },
      ],
    });
    // Never plaintext.
    expect(JSON.stringify(sealed)).not.toContain("k-1");
    if (sealed === null) throw new Error("sealed");
    expect(await openSealed(released, sealed)).toEqual({
      "bybit-key": "k-1",
      "bybit-secret": "s-1",
    });

    // A KMS keyring's records are sealed too (no crypto in `sealed`), and
    // open with its released key.
    const kms = await inAction(async (ctx) => ({
      released: await secrets.releaseKey(ctx, {
        tenant: "t2",
        group: "bot",
        purpose: "bot",
      }),
      sealed: await secrets.sealed(ctx, { tenant: "t2", group: "bot" }),
    }));
    if (kms.sealed === null) throw new Error("sealed");
    // The same from a real query ctx: no key needed, so no wrong_context.
    expect(
      await inQuery((ctx) =>
        secrets.sealed(ctx, { tenant: "t2", group: "bot" }),
      ),
    ).toEqual(kms.sealed);
    expect(await openSealed(kms.released, kms.sealed)).toEqual({
      a: "kms-value",
    });
    // Another group's key doesn't open these records.
    const wrong = await openSealed(released, kms.sealed).then(
      () => "ok",
      (e: SecretsError) => e.code,
    );
    expect(wrong).toBe("integrity");
    // A missing group is null.
    expect(
      await inQuery((ctx) => secrets.sealed(ctx, { group: "nope" })),
    ).toBeNull();
  });
});
