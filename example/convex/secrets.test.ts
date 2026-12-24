import { afterEach, expect, test, vi } from "vitest";
import { secretsFor } from "./secrets";

const KEY_A =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const KEY_B =
  "arn:aws:kms:us-east-1:111122223333:key/0987dcba-09fe-87dc-65ba-ab0987654321";

afterEach(() => {
  vi.unstubAllEnvs();
});

test("only the env keyring is declared when no KMS key id is set", () => {
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", undefined);
  vi.stubEnv("EXAMPLE_KMS_ENDPOINT", "http://127.0.0.1:4599");

  const { options } = secretsFor();

  expect(Object.keys(options.keyrings)).toEqual(["app"]);
  expect(options.keyrings.app).toEqual({ kek: "env" });
  // An endpoint for an undeclared keyring would be refused.
  expect(options.testEndpoints).toBeUndefined();
});

test("the KMS keyring reads its key id on each call", () => {
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", KEY_A);
  const before = secretsFor().options.keyrings.users;
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", KEY_B);
  const after = secretsFor().options.keyrings.users;

  expect(before).toMatchObject({
    kek: "aws-kms",
    keyId: KEY_A,
    releasable: true,
  });
  expect(after).toMatchObject({ kek: "aws-kms", keyId: KEY_B });
});

test("KMS calls go to a test endpoint only when one is set", () => {
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", KEY_A);
  vi.stubEnv("EXAMPLE_KMS_ENDPOINT", undefined);
  expect(secretsFor().options.testEndpoints).toBeUndefined();

  vi.stubEnv("EXAMPLE_KMS_ENDPOINT", "http://fake-kms:4599");
  expect(secretsFor().options.testEndpoints).toEqual({
    users: "http://fake-kms:4599",
  });
});

test("a malformed key id is refused when the client is built", () => {
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", "alias/secrets");
  expect(() => secretsFor()).toThrow(/alias/);
});
