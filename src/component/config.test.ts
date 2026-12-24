/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { describe, expect, test } from "vitest";
import { script } from "../../test/app/script.js";
import {
  credentialsAction,
  credentialsQuery,
  testApp,
} from "../../test/app.js";
import { buildConfig } from "../client/config.js";
import type { KeyringDecl, SecretsOptions } from "../shared/convexTypes.js";
import { SecretsError } from "../shared/errors.js";
import { validateOptions } from "../shared/names.js";
import type { SecretsConfig } from "../shared/types.js";
import {
  configByHash,
  configForRow,
  recordConfig,
  testEndpointFor,
} from "./config.js";
import { providerAccess } from "./credentials.js";
import schema from "./schema.js";

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

type KmsDecl = Extract<KeyringDecl, { kek: "aws-kms" }>;

const kms = (credentials: KmsDecl["credentials"]): KmsDecl => ({
  kek: "aws-kms",
  keyId: ARN,
  credentials,
});

/** The code a call throws, or "ok". */
async function codeOf(fn: () => unknown): Promise<string> {
  try {
    await fn();
    return "ok";
  } catch (e) {
    if (e instanceof SecretsError) return e.code;
    throw e;
  }
}

describe("config by hash", () => {
  test("same options give same hash", async () => {
    const { inAction } = testApp();
    const a: SecretsOptions = {
      keyrings: {
        app: { kek: "env", releasable: true },
        users: {
          ...kms({ query: credentialsQuery }),
          context: { b: "2", a: "1" },
        },
      },
      testEndpoints: { users: "http://127.0.0.1:4566" },
    };
    // The same declarations, keys in another order, an undefined field.
    const b: SecretsOptions = {
      testEndpoints: { users: "http://127.0.0.1:4566" },
      keyrings: {
        users: {
          context: { a: "1", b: "2" },
          credentials: { query: credentialsQuery },
          keyId: ARN,
          kek: "aws-kms",
          releasable: undefined,
        },
        app: { releasable: true, kek: "env" },
      },
    };
    const [one, two] = await inAction(async () => [
      await buildConfig(a),
      await buildConfig(b),
    ]);
    expect(one.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(two.hash).toBe(one.hash);
    expect(two.config).toEqual(one.config);
    // The handle is a string, and nothing undefined is left in the config.
    const users = one.config.keyrings.users as { credentials: unknown };
    expect(users.credentials).toEqual({
      kind: "query",
      handle: expect.stringMatching(/^function:\/\//),
    });
    expect(JSON.stringify(one.config)).not.toMatch(/undefined/);
    // A different declaration hashes differently.
    const other = await inAction(() =>
      buildConfig({ ...a, testEndpoints: undefined }),
    );
    expect(other.hash).not.toBe(one.hash);
  });

  test("handle kind is part of the hash", async () => {
    const { inAction } = testApp();
    // One function's handle given as each kind: the handle strings match,
    // so only the kind tells the configs apart.
    const [asQuery, asAction] = await inAction(async () => [
      await buildConfig({
        keyrings: { users: kms({ query: credentialsQuery }) },
      }),
      await buildConfig({
        keyrings: {
          users: kms({ action: credentialsQuery as never }),
        },
      }),
    ]);
    const handle = (c: SecretsConfig) =>
      (c.keyrings.users as { credentials: { kind: string; handle: string } })
        .credentials;
    expect(handle(asQuery.config).handle).toBe(handle(asAction.config).handle);
    expect(handle(asQuery.config).kind).toBe("query");
    expect(handle(asAction.config).kind).toBe("action");
    expect(asAction.hash).not.toBe(asQuery.hash);
    // And an action handle of another function, for completeness.
    const real = await inAction(() =>
      buildConfig({ keyrings: { users: kms({ action: credentialsAction }) } }),
    );
    expect(real.hash).not.toBe(asQuery.hash);
  });

  test("recordConfig writes a hash once, configByHash reads it back", async () => {
    const t = convexTest(schema, import.meta.glob("./**/*.ts"));
    const config: SecretsConfig = { keyrings: { app: { kek: "env" } } };
    await t.run(async (ctx) => {
      await recordConfig(ctx, config, "h1");
      await recordConfig(ctx, config, "h1");
      await recordConfig(ctx, { keyrings: {} }, "h2");
    });
    await t.run(async (ctx) => {
      expect(await ctx.db.query("configs").collect()).toHaveLength(2);
      expect(await configByHash(ctx, "h1")).toEqual(config);
      expect(await configForRow(ctx, { configHash: "h1" })).toEqual(config);
      const missing = await configByHash(ctx, "nope").catch((e) => e);
      expect(missing).toBeInstanceOf(SecretsError);
      expect(missing.code).toBe("not_found");
      expect(missing.message).toMatch(/no config is recorded/);
    });
  });
});

describe("testEndpoints", () => {
  const PUBLIC = [
    "https://kms.us-east-1.amazonaws.com",
    "http://kms.us-east-1.amazonaws.com",
    "http://8.8.8.8",
    "http://134744072",
    "http://10.0.0.1@evil.test",
    "http://user:pw@10.0.0.1",
    "http://[2001:db8::1]",
    "http://[::ffff:8.8.8.8]",
    "http://10.0.0.1/?x=1",
    "ftp://10.0.0.1",
    "not a url",
  ];
  const PRIVATE = [
    "http://127.0.0.1:4566",
    "http://10.1.2.3",
    "http://172.16.0.9:8080/kms",
    "http://192.168.1.10",
    "http://[::1]:4566",
    "http://[fd12:3456::1]",
    "http://fake-kms:4566",
    "http://localhost:4566",
  ];
  const withEndpoint = (url: string): SecretsOptions => ({
    keyrings: { users: kms({ query: credentialsQuery }) },
    testEndpoints: { users: url },
  });

  test("public testEndpoint refused", async () => {
    // By the client's check, at construction.
    for (const url of PUBLIC) {
      expect(await codeOf(() => validateOptions(withEndpoint(url))), url).toBe(
        "invalid_argument",
      );
    }
    for (const url of PRIVATE) {
      expect(await codeOf(() => validateOptions(withEndpoint(url))), url).toBe(
        "ok",
      );
    }

    // And again by the component, before the credentials handle is asked.
    for (const url of PUBLIC) {
      const config: SecretsConfig = {
        keyrings: {
          users: {
            kek: "aws-kms",
            keyId: ARN,
            credentials: { kind: "query", handle: "function://;x:y" },
          },
        },
        testEndpoints: { users: url },
      };
      expect(await codeOf(() => testEndpointFor(config, "users")), url).toBe(
        "invalid_argument",
      );
    }
    const { inAction } = testApp();
    const config = await inAction(async (ctx) => {
      const built = await buildConfig(withEndpoint("http://127.0.0.1:4566"));
      const bad = {
        ...built.config,
        testEndpoints: { users: "https://kms.example.com" },
      };
      expect(
        await codeOf(async () => {
          const access = providerAccess(ctx, bad, "users");
          await access.credentials?.("generate", ARN);
        }),
      ).toBe("invalid_argument");
      return built.config;
    });
    expect(script.calls).toEqual([]);
    // What was checked is what is fetched: the parsed URL, no trailing `/`.
    expect(
      testEndpointFor(
        { ...config, testEndpoints: { users: "HTTP://Fake-KMS:4566/" } },
        "users",
      ),
    ).toBe("http://fake-kms:4566");
    expect(testEndpointFor(config, "users")).toBe("http://127.0.0.1:4566");
    expect(
      testEndpointFor({ ...config, testEndpoints: undefined }, "users"),
    ).toBeUndefined();
  });

  test("an env keyring takes no testEndpoint", async () => {
    expect(
      await codeOf(() =>
        validateOptions({
          keyrings: { app: { kek: "env" } },
          testEndpoints: { app: "http://127.0.0.1:4566" },
        }),
      ),
    ).toBe("invalid_argument");
    expect(
      await codeOf(() =>
        testEndpointFor(
          {
            keyrings: { app: { kek: "env" } },
            testEndpoints: { app: "http://127.0.0.1:4566" },
          },
          "app",
        ),
      ),
    ).toBe("invalid_argument");
  });
});
