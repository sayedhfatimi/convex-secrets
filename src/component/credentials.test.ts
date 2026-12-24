/// <reference types="vite/client" />
import { afterEach, describe, expect, test, vi } from "vitest";
import { script, TEST_KEY_ID, TEST_SECRET } from "../../test/app/script.js";
import {
  credentialsAction,
  credentialsQuery,
  testApp,
} from "../../test/app.js";
import { buildConfig } from "../client/config.js";
import type { KeyringDecl } from "../shared/convexTypes.js";
import { SecretsError } from "../shared/errors.js";
import type { Purpose } from "../shared/types.js";
import * as credentials from "./credentials.js";
import { credentialsFor, providerAccess } from "./credentials.js";

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const TENANT_ARN =
  "arn:aws:kms:us-east-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef";
const ALIAS = "arn:aws:kms:us-east-1:111122223333:alias/tenant-key";

const kms = (
  c: Extract<KeyringDecl, { kek: "aws-kms" }>["credentials"],
): KeyringDecl => ({ kek: "aws-kms", keyId: ARN, credentials: c });

/** A built config with keyring `users` asking the query handle, `jobs` the action. */
async function setup() {
  const app = testApp();
  const config = await app.inAction(async () =>
    buildConfig({
      keyrings: {
        app: { kek: "env" },
        users: kms({ query: credentialsQuery }),
        jobs: kms({ action: credentialsAction }),
      },
    }),
  );
  return { ...app, config: config.config };
}

/** What a call threw, as a `SecretsError`'s fields (an action returns plain data). */
async function thrown(p: Promise<unknown>) {
  const e = await p.then(
    () => {
      throw new Error("expected a throw");
    },
    (e: unknown) => e,
  );
  expect(e).toBeInstanceOf(SecretsError);
  const { code, message, keyring, tenant } = e as SecretsError;
  return {
    code,
    message,
    ...(keyring === undefined ? {} : { keyring }),
    ...(tenant === undefined ? {} : { tenant }),
  };
}

const CONSOLE = ["log", "info", "warn", "error", "debug"] as const;

const ALL: Purpose[] = [
  "generate",
  "unwrap",
  "wrap",
  "rewrap",
  "release",
  "check",
];

describe("credentialsFor", () => {
  test("query and action handles both called", async () => {
    const { inAction, config } = await setup();
    const [viaQuery, viaAction] = await inAction(async (ctx) => [
      await credentialsFor(ctx, config, "users", "unwrap", ARN),
      await credentialsFor(ctx, config, "jobs", "generate", ARN, "t1"),
    ]);
    expect(viaQuery).toEqual({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
    });
    expect(viaAction).toEqual(viaQuery);
    expect(script.calls).toEqual([
      { keyring: "users", purpose: "unwrap", keyArn: ARN, via: "query" },
      {
        keyring: "jobs",
        purpose: "generate",
        keyArn: ARN,
        tenant: "t1",
        via: "action",
      },
    ]);
  });

  test("null credentials is credentials_failed without callback text", async () => {
    const { inAction, config } = await setup();
    const logs = CONSOLE.map((m) => vi.spyOn(console, m));
    script.respond = () => null;
    const nulled = await inAction((ctx) =>
      thrown(credentialsFor(ctx, config, "users", "unwrap", ARN, "t1")),
    );
    expect(nulled.code).toBe("credentials_failed");
    expect(nulled.message).toBe("credentials callback returned null");
    expect(nulled.keyring).toBe("users");
    expect(nulled.tenant).toBe("t1");

    // A throw: the callback's own text (which may quote a secret) is dropped.
    script.respond = () => {
      throw new Error(`boom ${TEST_SECRET}`);
    };
    for (const keyring of ["users", "jobs"]) {
      const threw = await inAction((ctx) =>
        thrown(credentialsFor(ctx, config, keyring, "unwrap", ARN)),
      );
      expect(threw.code).toBe("credentials_failed");
      expect(threw.message).toBe("credentials callback failed");
      expect(JSON.stringify(threw)).not.toMatch(/boom|sk-test/);
    }

    // An unusable answer: no secret of it is echoed either.
    for (const bad of [
      { accessKeyId: TEST_KEY_ID },
      { accessKeyId: "", secretAccessKey: TEST_SECRET },
      { accessKeyId: TEST_KEY_ID, secretAccessKey: 7 },
      {
        accessKeyId: TEST_KEY_ID,
        secretAccessKey: TEST_SECRET,
        sessionToken: "",
      },
      "a string",
    ]) {
      script.respond = () => bad;
      const e = await inAction((ctx) =>
        thrown(credentialsFor(ctx, config, "users", "unwrap", ARN)),
      );
      expect(e.code, JSON.stringify(bad)).toBe("credentials_failed");
      expect(e.message).not.toContain(TEST_SECRET);
      expect(e.message).not.toContain(TEST_KEY_ID);
    }
    // Nothing was logged on the way.
    for (const spy of logs) expect(spy).not.toHaveBeenCalled();
    for (const spy of logs) spy.mockRestore();
  });

  test("tenant keyArn honoured for generate, wrap and rewrap, never unwrap", async () => {
    const { inAction, config } = await setup();
    script.respond = () => ({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
      sessionToken: "session-token-value",
      keyArn: TENANT_ARN,
      extra: "dropped",
    });
    const got = await inAction(async (ctx) => {
      const out: Record<string, unknown> = {};
      for (const purpose of ALL) {
        out[purpose] = await credentialsFor(
          ctx,
          config,
          "users",
          purpose,
          ARN,
          "t1",
        );
      }
      return out;
    });
    const base = {
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
      sessionToken: "session-token-value",
    };
    for (const purpose of ["generate", "wrap", "rewrap"]) {
      expect(got[purpose], purpose).toEqual({ ...base, keyArn: TENANT_ARN });
    }
    for (const purpose of ["unwrap", "release", "check"]) {
      expect(got[purpose], purpose).toEqual(base);
    }

    // The closure the providers get asks the same way.
    const viaClosure = await inAction(async (ctx) => {
      const access = providerAccess(ctx, config, "users");
      expect(access.endpoint).toBeUndefined();
      return [
        await access.credentials?.("wrap", ARN, "t1"),
        await access.credentials?.("unwrap", ARN, "t1"),
      ];
    });
    expect(viaClosure).toEqual([{ ...base, keyArn: TENANT_ARN }, base]);
  });

  test("alias keyArn from the callback refused", async () => {
    const { inAction, config } = await setup();
    const keys = { accessKeyId: TEST_KEY_ID, secretAccessKey: TEST_SECRET };
    for (const keyArn of [
      ALIAS,
      "alias/tenant-key",
      "1234abcd",
      "not-arn",
      "",
    ]) {
      script.respond = () => ({ ...keys, keyArn });
      // Refused where it would be used: a purpose choosing the target key.
      for (const purpose of ["generate", "wrap", "rewrap"] as const) {
        const e = await inAction((ctx) =>
          thrown(credentialsFor(ctx, config, "users", purpose, ARN, "t1")),
        );
        expect(e.code, `${keyArn} ${purpose}`).toBe("invalid_argument");
        expect(e.keyring).toBe("users");
        expect(e.message).toContain('keyring "users"');
        // Never the ARN the callback returned.
        if (keyArn !== "") expect(e.message).not.toContain(keyArn);
        expect(e.message).not.toContain(TEST_SECRET);
      }
      // Ignored, unvalidated, where it is never used (D1): a misconfigured
      // tenant key can't break reads.
      for (const purpose of ["unwrap", "release", "check"] as const) {
        const got = await inAction((ctx) =>
          credentialsFor(ctx, config, "users", purpose, ARN, "t1"),
        );
        expect(got, `${keyArn} ${purpose}`).toEqual(keys);
      }
    }
  });

  test("a keyring with no credentials handle is refused before any call", async () => {
    const { inAction, config } = await setup();
    const undeclared = await inAction((ctx) =>
      thrown(credentialsFor(ctx, config, "nope", "unwrap", ARN)),
    );
    expect(undeclared.code).toBe("invalid_argument");
    const env = await inAction((ctx) =>
      thrown(credentialsFor(ctx, config, "app", "unwrap", ARN)),
    );
    expect(env.code).toBe("credentials_failed");
    expect(script.calls).toEqual([]);
  });
});

describe("awsEnvCredentials", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  const args = { keyring: "users", purpose: "unwrap", keyArn: ARN };

  test("reads the named variables, null when they are unset", async () => {
    const { query } = testApp();
    vi.stubEnv("TEST_AWS_KEY_ID", "");
    vi.stubEnv("TEST_AWS_SECRET", "");
    vi.stubEnv("TEST_AWS_SESSION", "");
    expect(await query("envCredentials:withSession", args)).toBeNull();
    expect(await query("envCredentials:withoutSession", args)).toBeNull();

    vi.stubEnv("TEST_AWS_KEY_ID", TEST_KEY_ID);
    vi.stubEnv("TEST_AWS_SECRET", TEST_SECRET);
    expect(await query("envCredentials:withoutSession", args)).toEqual({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
    });
    // A named session variable unset is simply left out (it is optional).
    expect(await query("envCredentials:withSession", args)).toEqual({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
    });
    // Either key variable unset: no key on this deployment.
    for (const [id, secret] of [
      [TEST_KEY_ID, ""],
      ["", TEST_SECRET],
    ] as const) {
      vi.stubEnv("TEST_AWS_KEY_ID", id);
      vi.stubEnv("TEST_AWS_SECRET", secret);
      vi.stubEnv("TEST_AWS_SESSION", "session");
      expect(await query("envCredentials:withSession", args)).toBeNull();
      expect(await query("envCredentials:withoutSession", args)).toBeNull();
    }
    vi.stubEnv("TEST_AWS_KEY_ID", TEST_KEY_ID);
    vi.stubEnv("TEST_AWS_SECRET", TEST_SECRET);

    vi.stubEnv("TEST_AWS_SESSION", "session");
    expect(await query("envCredentials:withSession", args)).toEqual({
      accessKeyId: TEST_KEY_ID,
      secretAccessKey: TEST_SECRET,
      sessionToken: "session",
    });
  });
});

/**
 * The component's own modules (not tests, not generated code), as text:
 * read at build time, so the edge runtime needs no file system.
 */
const sources = import.meta.glob<string>(
  ["./**/*.ts", "!./**/*.test.ts", "!./_generated/**"],
  { query: "?raw", import: "default", eager: true },
);

/** `text` without its comments, so prose about the handle doesn't count. */
const code = (text: string) =>
  text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");

describe("the credentials handle's one route", () => {
  test("credentials.ts exports no generic handle caller", () => {
    expect(Object.keys(sources)).toContain("./credentials.ts");
    expect(Object.keys(credentials)).not.toContain("callHandle");
  });

  test("only credentialsFor asks the app's credentials handle", () => {
    const own = code(sources["./credentials.ts"] as string);
    // `callHandle` is defined once and called once, by `credentialsFor`.
    expect(own.match(/\bcallHandle\(/g)).toHaveLength(2);
    const body = own.slice(own.indexOf("export async function credentialsFor"));
    expect(body.slice(0, body.indexOf("\n}\n"))).toMatch(/\bcallHandle\(/);
    for (const [name, text] of Object.entries(sources)) {
      if (name === "./credentials.ts") continue;
      const src = code(text);
      expect(src, name).not.toMatch(/\bcallHandle\b/);
      // No handle read off a config, nor passed to a run call.
      expect(src, name).not.toMatch(/\.credentials\.handle\b/);
      expect(src, name).not.toMatch(/\brun(Query|Action)\([^;]*credentials/);
    }
  });
});
