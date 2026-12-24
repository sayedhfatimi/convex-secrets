/// <reference types="vite/client" />
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { credentialsQuery, testApp } from "../../test/app.js";
import { toBase64 } from "../crypto/bytes.js";
import * as testExports from "../test.js";
import { Secrets, SecretsError } from "./index.js";

beforeEach(() => {
  const key = toBase64(crypto.getRandomValues(new Uint8Array(32)));
  vi.stubEnv("SECRETS_KEKS", `app:1:${key}`);
});
afterEach(() => {
  vi.unstubAllEnvs();
  testExports.resetProviders();
});

describe("the client", () => {
  test("constructor refuses an alias keyId", () => {
    const { component } = testApp();
    for (const keyId of [
      "alias/secrets",
      "arn:aws:kms:us-east-1:111122223333:alias/secrets",
    ]) {
      expect(
        () =>
          new Secrets(component, {
            keyrings: {
              users: {
                kek: "aws-kms",
                keyId,
                credentials: { query: "credentials:query" as never },
              },
            },
          }),
      ).toThrow(/alias/);
    }
  });

  test("component errors arrive as SecretsError with code", async () => {
    const { component, inAction, inQuery } = testApp();
    const secrets = new Secrets(component, {
      keyrings: { app: { kek: "env" } },
    });
    const ref = { tenant: "t1", group: "g", name: "missing" };
    const seen = async (p: Promise<unknown>) => {
      try {
        await p;
        return null;
      } catch (e) {
        if (!(e instanceof SecretsError)) throw e;
        return { code: e.code, group: e.group, name: e.secretName };
      }
    };
    expect(await inQuery((ctx) => seen(secrets.getOrThrow(ctx, ref)))).toEqual({
      code: "not_found",
      group: "g",
      name: "missing",
    });
    // Thrown by the component, across its boundary.
    expect(
      await inAction((ctx) =>
        seen(secrets.releaseKey(ctx, { ...ref, purpose: "bot" })),
      ),
    ).toEqual({ code: "not_found", group: "g", name: undefined });
    expect(
      await inQuery((ctx) => seen(secrets.events(ctx, { group: "" }))),
    ).toMatchObject({ code: "invalid_argument" });
  });

  test("the ./test fake KMS drives the registered component", async () => {
    const keyArn =
      "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    const { component, inAction } = testApp();
    const fake = testExports.createFakeKms({ keys: [keyArn] });
    testExports.registerProvider("aws-kms", testExports.fakeKmsProvider(fake));
    const secrets = new Secrets(component, {
      keyrings: {
        vault: {
          kek: "aws-kms",
          keyId: keyArn,
          credentials: { query: credentialsQuery },
        },
      },
    });
    const ref = { group: "g", name: "n" };

    const got = await inAction(async (ctx) => {
      await secrets.createGroup(ctx, { group: "g", keyring: "vault" });
      await secrets.put(ctx, { ...ref, value: "v" });
      return await secrets.get(ctx, ref);
    });

    expect(got).toMatchObject({ ok: true, value: "v" });
    // One data key, then an unwrap each for the put and the get.
    expect(fake.calls.map((c) => [c.op, c.keyId])).toEqual([
      ["GenerateDataKey", keyArn],
      ["Decrypt", keyArn],
      ["Decrypt", keyArn],
    ]);
  });

  test("the ./test entry exports the registration and the fake KMS", () => {
    expect(Object.keys(testExports).sort()).toEqual([
      "createFakeKms",
      "default",
      "fakeKmsProvider",
      "register",
      "registerProvider",
      "resetProviders",
    ]);
  });
});
