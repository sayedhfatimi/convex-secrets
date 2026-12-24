import { describe, expect, test } from "vitest";
import { toBase64 } from "../src/crypto/bytes.js";
import { createKmsProvider } from "../src/providers/aws-kms/index.js";
import type { ProviderContext } from "../src/providers/types.js";
import { SecretsError } from "../src/shared/errors.js";
import type { KeyringConfig } from "../src/shared/types.js";
import { FAKE_KMS_KEYS, fakeKmsServer } from "./fake-kms-server.js";
import { CREDS, fixture, NOW } from "./kms.js";

/**
 * The fake KMS server the backend probes run against, driven through the
 * real KMS provider (its own `fetch` path, at the test endpoint the example
 * is given): what it answers is what the provider reads.
 */

const ORIGIN = "http://cs-fake-kms:4010";
const [KEY1, KEY2, EU_KEY] = FAKE_KMS_KEYS;
const b = { group: "probe:kms", keyring: "users" };

function setup() {
  const server = fakeKmsServer();
  const urls: string[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    urls.push(req.url);
    return server.handle(req);
  }) as typeof globalThis.fetch;
  const decl = (keyId: string): KeyringConfig => ({
    kek: "aws-kms",
    keyId,
    credentials: { kind: "query", handle: "h" },
  });
  const pc = (keyId: string = KEY1): ProviderContext => ({
    keyring: "users",
    decl: decl(keyId),
    credentials: async () => CREDS,
    fetch,
    endpoint: ORIGIN,
    now: () => NOW,
    sleep: async () => {},
  });
  const local = async (method: string, path: string, body?: unknown) => {
    const res = await server.handle(
      new Request(`${ORIGIN}${path}`, {
        method,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
    );
    return { status: res.status, json: (await res.json()) as unknown };
  };
  return { provider: createKmsProvider(), pc, urls, local };
}

async function failure(p: Promise<unknown>): Promise<SecretsError> {
  const e = await p.then(
    () => {
      throw new Error("expected a rejection");
    },
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(SecretsError);
  return e as SecretsError;
}

describe("fake KMS server", () => {
  test("keys: two in one region, one in another, one account, all enabled", async () => {
    const { local } = setup();
    const { status, json } = await local("GET", "/_fake/keys");
    expect(status).toBe(200);
    expect(json).toEqual({
      keys: FAKE_KMS_KEYS.map((arn) => ({ arn, state: "Enabled" })),
    });
    const regions = FAKE_KMS_KEYS.map((k) => k.split(":")[3]);
    expect(regions).toEqual(["us-east-1", "us-east-1", "eu-west-2"]);
    expect(FAKE_KMS_KEYS.every((k) => k.split(":")[4] === "111122223333")).toBe(
      true,
    );
  });

  test("every key makes and opens a data key through the provider, at the test endpoint", async () => {
    const { provider, pc, urls } = setup();
    for (const key of FAKE_KMS_KEYS) {
      const made = await provider.generate(pc(key), b);
      expect(made.kek).toEqual({ kind: "aws-kms", keyArn: key });
      expect(await provider.unwrap(pc(key), b, made)).toEqual(made.dek);
    }
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.every((u) => u === `${ORIGIN}/`)).toBe(true);
  });

  test("a rewrap to the second key is a ReEncrypt naming it, and the old key may then go", async () => {
    const { provider, pc, local } = setup();
    const made = await provider.generate(pc(KEY1), b);
    const moved = await provider.rewrap?.(pc(KEY2), b, made, KEY2);
    expect(moved?.kek).toEqual({ kind: "aws-kms", keyArn: KEY2 });
    await local("POST", "/_fake/keys/disable", { arn: KEY1 });
    expect(await provider.unwrap(pc(KEY2), b, moved as typeof made)).toEqual(
      made.dek,
    );
    const { json } = await local("GET", "/_fake/calls");
    const calls = (json as { calls: { op: string; keyId?: string }[] }).calls;
    expect(calls.map((c) => c.op)).toEqual([
      "GenerateDataKey",
      "ReEncrypt",
      "Decrypt",
    ]);
    expect(calls[1]?.keyId).toBe(KEY2);
  });

  test("a disabled key refuses as key_unavailable until enabled again", async () => {
    const { provider, pc, local } = setup();
    const made = await provider.generate(pc(EU_KEY), b);
    const off = await local("POST", "/_fake/keys/disable", { arn: EU_KEY });
    expect(off).toEqual({
      status: 200,
      json: { arn: EU_KEY, state: "Disabled" },
    });
    const e = await failure(provider.unwrap(pc(EU_KEY), b, made));
    expect(e.code).toBe("key_unavailable");
    expect((await local("GET", "/_fake/keys")).json).toEqual({
      keys: FAKE_KMS_KEYS.map((arn) => ({
        arn,
        state: arn === EU_KEY ? "Disabled" : "Enabled",
      })),
    });
    await local("POST", "/_fake/keys/enable", { arn: EU_KEY });
    expect(await provider.unwrap(pc(EU_KEY), b, made)).toEqual(made.dek);
  });

  test("the call log names operations, keys and contexts, never a blob, a data key or a credential", async () => {
    const { provider, pc, local } = setup();
    const made = await provider.generate(pc(KEY1), b);
    await provider.unwrap(pc(KEY1), b, made);
    const { status, json } = await local("GET", "/_fake/calls");
    expect(status).toBe(200);
    const text = JSON.stringify(json);
    const calls = (json as { calls: Record<string, unknown>[] }).calls;
    expect(calls).toHaveLength(2);
    for (const c of calls) {
      expect(
        Object.keys(c).every((k) => ["op", "keyId", "context"].includes(k)),
      ).toBe(true);
    }
    expect(calls[0]).toMatchObject({ op: "GenerateDataKey", keyId: KEY1 });
    expect(text).toContain("probe:kms");
    for (const secret of [
      made.wrappedDek,
      toBase64(made.dek),
      CREDS.accessKeyId,
      CREDS.secretAccessKey,
      CREDS.sessionToken,
    ]) {
      expect(text).not.toContain(secret);
    }
  });

  test("unknown routes and keys are 404; the API is POST / only", async () => {
    const { local } = setup();
    expect((await local("GET", "/")).status).toBe(404);
    expect((await local("GET", "/_fake/nothing")).status).toBe(404);
    expect(
      (await local("POST", "/_fake/keys/disable", { arn: "arn:nope" })).status,
    ).toBe(404);
    expect((await local("POST", "/_fake/keys/enable", {})).status).toBe(404);
  });

  test("an unsigned API request is refused as KMS refuses it", async () => {
    const { local } = setup();
    const { status, json } = await local("POST", "/", { KeyId: KEY1 });
    // As KMS answered an unsigned request live (2026-12-24).
    const live = fixture("unsigned");
    expect({ status, json }).toEqual({ status: live.status, json: live.body });
  });

  test("its replies carry the fields KMS's did live, KeyOrigin included", async () => {
    const { pc, local } = setup();
    let seen: Record<string, unknown> | undefined;
    const spy = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await (pc().fetch as typeof globalThis.fetch)(input, init);
      seen = (await res.clone().json()) as Record<string, unknown>;
      return res;
    }) as typeof globalThis.fetch;
    await createKmsProvider({ fetch: spy }).generate(pc(KEY1), b);
    const live = fixture("generateDataKey.ok").body as Record<string, unknown>;
    expect(Object.keys(seen ?? {}).sort()).toEqual(Object.keys(live).sort());
    expect(seen?.KeyOrigin).toBe("AWS_KMS");
    expect((await local("GET", "/_fake/calls")).json).toMatchObject({
      calls: [{ op: "GenerateDataKey", keyId: KEY1 }],
    });
  });
});
