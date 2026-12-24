/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { afterEach, expect, test, vi } from "vitest";
import { internal } from "./_generated/api";

const modules = import.meta.glob(["./**/*.*s", "!./**/*.test.ts"]);

const ARGS = {
  keyring: "users",
  purpose: "check" as const,
  keyArn:
    "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};

/** A throwaway string standing in for a credential. */
const made = (prefix: string) =>
  `${prefix}${Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("")}`;

afterEach(() => {
  vi.unstubAllEnvs();
});

test("answers null when the deployment has no AWS key", async () => {
  vi.stubEnv("EXAMPLE_AWS_ACCESS_KEY_ID", undefined);
  vi.stubEnv("EXAMPLE_AWS_SECRET_ACCESS_KEY", undefined);
  const t = convexTest(undefined, modules);

  expect(await t.query(internal.credentials.aws, ARGS)).toBeNull();
});

test("reads the access key from the named variables", async () => {
  const accessKeyId = made("AKIA");
  const secretAccessKey = made("");
  const sessionToken = made("");
  vi.stubEnv("EXAMPLE_AWS_ACCESS_KEY_ID", accessKeyId);
  vi.stubEnv("EXAMPLE_AWS_SECRET_ACCESS_KEY", secretAccessKey);
  vi.stubEnv("EXAMPLE_AWS_SESSION_TOKEN", undefined);
  const t = convexTest(undefined, modules);

  expect(await t.query(internal.credentials.aws, ARGS)).toEqual({
    accessKeyId,
    secretAccessKey,
  });

  vi.stubEnv("EXAMPLE_AWS_SESSION_TOKEN", sessionToken);
  expect(await t.query(internal.credentials.aws, ARGS)).toEqual({
    accessKeyId,
    secretAccessKey,
    sessionToken,
  });
});
