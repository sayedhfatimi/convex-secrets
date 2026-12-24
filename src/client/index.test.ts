/// <reference types="vite/client" />
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { testApp } from "../../test/app.js";
import { toBase64 } from "../crypto/bytes.js";
import * as testExports from "../test.js";
import { Secrets, SecretsError } from "./index.js";

beforeEach(() => {
  const key = toBase64(crypto.getRandomValues(new Uint8Array(32)));
  vi.stubEnv("SECRETS_KEKS", `app:1:${key}`);
});
afterEach(() => {
  vi.unstubAllEnvs();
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
