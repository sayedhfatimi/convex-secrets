import { afterEach, describe, expect, test } from "vitest";
import { CREDS, EU_KEY, fixture, KEY, KEY2, NOW } from "../../test/kms.js";
import { toBase64 } from "../crypto/bytes.js";
import { SecretsError } from "../shared/errors.js";
import type { KeyringConfig } from "../shared/types.js";
import { encryptionContext } from "./aws-kms/index.js";
import { createFakeKms, fakeKmsProvider } from "./fake-kms.js";
import { providerFor, registerProvider, resetProviders } from "./registry.js";
import type { ProviderContext } from "./types.js";

const decl: KeyringConfig = {
  kek: "aws-kms",
  keyId: KEY,
  credentials: { kind: "action", handle: "h" },
  context: { app: "demo" },
};
const b = { tenant: "t1", group: "user:abc", keyring: "users" };

const context = (over: Partial<ProviderContext> = {}): ProviderContext => ({
  keyring: "users",
  decl,
  credentials: async () => CREDS,
  now: () => NOW,
  sleep: async () => {},
  ...over,
});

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

/** A raw KMS JSON call to the fake, signed as the provider signs. */
async function raw(
  fake: ReturnType<typeof createFakeKms>,
  op: string,
  body: unknown,
  region = "us-east-1",
) {
  const res = await fake.fetch(`https://kms.${region}.amazonaws.com/`, {
    method: "POST",
    headers: {
      "content-type": "application/x-amz-json-1.1",
      "x-amz-target": `TrentService.${op}`,
      authorization: `AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261223/${region}/kms/aws4_request, SignedHeaders=host;x-amz-date;x-amz-target, Signature=${"0".repeat(64)}`,
    },
    body: JSON.stringify(body),
  });
  return {
    status: res.status,
    json: (await res.json()) as Record<string, unknown>,
  };
}

afterEach(() => resetProviders());

describe("fake KMS", () => {
  test("round trip through the provider's own code path", async () => {
    const fake = createFakeKms({ keys: [KEY, KEY2] });
    const p = fakeKmsProvider(fake);
    const pc = context();
    const made = await p.generate(pc, b);
    expect(made.kek).toEqual({ kind: "aws-kms", keyArn: KEY });
    expect(made.dek).toHaveLength(32);
    expect(await p.unwrap(pc, b, made)).toEqual(made.dek);

    const wrapped = await p.wrap(pc, b, made.dek);
    expect(wrapped.wrappedDek).not.toBe(made.wrappedDek);
    expect(await p.unwrap(pc, b, wrapped)).toEqual(made.dek);

    const moved = await p.rekey(
      context({ decl: { ...decl, keyId: KEY2 } }),
      b,
      made,
    );
    expect(moved?.kek).toEqual({ kind: "aws-kms", keyArn: KEY2 });
    expect(await p.unwrap(pc, b, moved as typeof made)).toEqual(made.dek);

    expect(fake.calls.map((c) => [c.op, c.keyId])).toEqual([
      ["GenerateDataKey", KEY],
      ["Decrypt", KEY],
      ["Encrypt", KEY],
      ["Decrypt", KEY],
      ["ReEncrypt", KEY2],
      ["Decrypt", KEY2],
    ]);
    expect(fake.calls[0]?.context).toEqual(encryptionContext(b, decl));
  });

  test("installs as the aws-kms provider", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    registerProvider("aws-kms", fakeKmsProvider(fake));
    const made = await providerFor("aws-kms").generate(context(), b);
    expect(made.kek).toEqual({ kind: "aws-kms", keyArn: KEY });
  });

  test("fake compares contexts order-insensitively", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    const pt = toBase64(new Uint8Array(32).fill(9));
    const enc = await raw(fake, "Encrypt", {
      KeyId: KEY,
      Plaintext: pt,
      EncryptionContext: { a: "one", b: "two", c: "three" },
    });
    expect(enc.status).toBe(200);
    const blob = enc.json.CiphertextBlob;

    const reordered = await raw(fake, "Decrypt", {
      CiphertextBlob: blob,
      EncryptionContext: { c: "three", a: "one", b: "two" },
    });
    expect(reordered.status).toBe(200);
    expect(reordered.json.Plaintext).toBe(pt);
    expect(reordered.json.KeyId).toBe(KEY);

    // Case-sensitive in keys and values; a missing or extra entry fails.
    for (const EncryptionContext of [
      { a: "one", b: "two", c: "three " },
      { A: "one", b: "two", c: "three" },
      { a: "one", b: "two", c: "Three" },
      { a: "one", b: "two" },
      { a: "one", b: "two", c: "three", d: "four" },
    ]) {
      const r = await raw(fake, "Decrypt", {
        CiphertextBlob: blob,
        EncryptionContext,
      });
      expect(r.status).toBe(400);
      expect(r.json.__type).toBe("InvalidCiphertextException");
    }
  });

  test("a pinned key that did not wrap the blob is IncorrectKeyException", async () => {
    const fake = createFakeKms({ keys: [KEY, KEY2] });
    const p = fakeKmsProvider(fake);
    const made = await p.generate(context(), b);
    const e = await failure(
      p.unwrap(context(), b, {
        ...made,
        kek: { kind: "aws-kms", keyArn: KEY2 },
      }),
    );
    expect(e.code).toBe("integrity");
    const r = await raw(fake, "Decrypt", {
      CiphertextBlob: made.wrappedDek,
      KeyId: KEY2,
      EncryptionContext: encryptionContext(b, decl),
    });
    expect(r.json.__type).toBe("IncorrectKeyException");
  });

  test("another row's context is integrity", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    const p = fakeKmsProvider(fake);
    const made = await p.generate(context(), b);
    const e = await failure(
      p.unwrap(context(), { ...b, group: "user:other" }, made),
    );
    expect(e.code).toBe("integrity");
  });

  test("access denied per operation, with causes", async () => {
    const fake = createFakeKms({
      keys: [KEY],
      accessDenied: { Decrypt: true },
    });
    const p = fakeKmsProvider(fake);
    const made = await p.generate(context(), b);
    const e = await failure(p.unwrap(context(), b, made));
    expect(e.code).toBe("access_denied");
    expect(e.message).toContain("kms:Decrypt");
    expect(e.causes?.length).toBeGreaterThan(0);
  });

  test("throttleOnce is retried through the provider", async () => {
    const slept: number[] = [];
    const fake = createFakeKms({
      keys: [KEY],
      throttleOnce: ["GenerateDataKey"],
    });
    const p = fakeKmsProvider(fake, { random: () => 1 });
    const made = await p.generate(
      context({ sleep: async (ms) => void slept.push(ms) }),
      b,
    );
    expect(made.kek).toEqual({ kind: "aws-kms", keyArn: KEY });
    expect(slept).toEqual([1000]);
    expect(fake.calls.map((c) => c.op)).toEqual([
      "GenerateDataKey",
      "GenerateDataKey",
    ]);
  });

  test("a disabled key is key_unavailable", async () => {
    const fake = createFakeKms({ keys: [KEY], disabledKeys: [KEY] });
    const e = await failure(fakeKmsProvider(fake).generate(context(), b));
    expect(e.code).toBe("key_unavailable");
    const d = await raw(fake, "DescribeKey", { KeyId: KEY });
    expect(d.status).toBe(200);
    expect(d.json.KeyMetadata).toMatchObject({
      Arn: KEY,
      KeyState: "Disabled",
      KeyUsage: "ENCRYPT_DECRYPT",
      KeySpec: "SYMMETRIC_DEFAULT",
    });
  });

  test("an unknown key is key_unavailable", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    const e = await failure(
      fakeKmsProvider(fake).generate(
        context({ decl: { ...decl, keyId: KEY2 } }),
        b,
      ),
    );
    expect(e.code).toBe("key_unavailable");
  });

  test("a request signed for another region does not find the key", async () => {
    const fake = createFakeKms({ keys: [EU_KEY] });
    const r = await raw(fake, "DescribeKey", { KeyId: EU_KEY }, "us-east-1");
    expect(r.json.__type).toBe("NotFoundException");
    const ok = await raw(fake, "DescribeKey", { KeyId: EU_KEY }, "eu-west-2");
    expect(ok.status).toBe(200);
  });

  test("an unsigned request is refused", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    const res = await fake.fetch("https://kms.us-east-1.amazonaws.com/", {
      method: "POST",
      headers: {
        "content-type": "application/x-amz-json-1.1",
        "x-amz-target": "TrentService.DescribeKey",
      },
      body: JSON.stringify({ KeyId: KEY }),
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { __type: string }).__type).toBe(
      "MissingAuthenticationTokenException",
    );
  });

  test("aliases resolve to their key, and the reply names the key arn", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    fake.createAlias("alias/app", KEY);
    const pt = toBase64(new Uint8Array(32).fill(1));
    for (const KeyId of [
      "alias/app",
      "arn:aws:kms:us-east-1:111122223333:alias/app",
    ]) {
      const r = await raw(fake, "Encrypt", { KeyId, Plaintext: pt });
      expect(r.status).toBe(200);
      expect(r.json.KeyId).toBe(KEY);
    }
  });

  test("aliasPolicy refuses as the alias-ARN Resource would", async () => {
    const fake = createFakeKms({ keys: [KEY], aliasPolicy: true });
    fake.createAlias("alias/app", KEY);
    const r = await raw(fake, "GenerateDataKey", {
      KeyId: "alias/app",
      KeySpec: "AES_256",
    });
    expect(r.status).toBe(400);
    expect(r.json.__type).toBe("AccessDeniedException");
    expect(String(r.json.Message)).toContain(
      `kms:GenerateDataKey on resource: ${KEY}`,
    );
    const e = await failure(fakeKmsProvider(fake).generate(context(), b));
    expect(e.code).toBe("access_denied");
    expect(e.causes?.[0]).toContain("alias ARN");
  });

  test("GenerateDataKey takes exactly one of KeySpec or NumberOfBytes", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    for (const body of [
      { KeyId: KEY },
      { KeyId: KEY, KeySpec: "AES_256", NumberOfBytes: 32 },
    ]) {
      const r = await raw(fake, "GenerateDataKey", body);
      expect(r.json.__type).toBe("ValidationException");
    }
  });
});

/** A body's fields and the type of each, as compared with a live reply. */
const shapeOf = (o: unknown): Record<string, string> =>
  Object.fromEntries(
    Object.entries(o as Record<string, unknown>)
      .map(([k, v]): [string, string] => [
        k,
        Array.isArray(v) ? "array" : typeof v,
      ])
      .sort(([a], [b]) => (a < b ? -1 : 1)),
  );

/** The live AccessDeniedException `Message` (2026-12-24, us-east-1). */
const DENIED =
  /^User: arn:aws:iam::\d{12}:user\/\S+ is not authorized to perform: kms:(\w+) on resource: (\S+) because no identity-based policy allows the kms:\1 action\. Go to https:\/\/\S+\/authorization-details\/(\w+) for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: \3$/;

describe("fake KMS answers as KMS did live (2026-12-24, us-east-1)", () => {
  test("success replies carry the live fields", async () => {
    const fake = createFakeKms({ keys: [KEY, KEY2] });
    const ctx = { "cs:keyring": "users" };
    const gen = await raw(fake, "GenerateDataKey", {
      KeyId: KEY,
      KeySpec: "AES_256",
      EncryptionContext: ctx,
    });
    const dec = await raw(fake, "Decrypt", {
      CiphertextBlob: gen.json.CiphertextBlob,
      EncryptionContext: ctx,
      KeyId: KEY,
    });
    const enc = await raw(fake, "Encrypt", {
      KeyId: KEY2,
      Plaintext: dec.json.Plaintext,
      EncryptionContext: ctx,
    });
    const re = await raw(fake, "ReEncrypt", {
      CiphertextBlob: gen.json.CiphertextBlob,
      SourceKeyId: KEY,
      SourceEncryptionContext: ctx,
      DestinationKeyId: KEY2,
      DestinationEncryptionContext: ctx,
    });
    const desc = await raw(fake, "DescribeKey", { KeyId: KEY });
    for (const [name, r] of [
      ["generateDataKey.ok", gen],
      ["decrypt.ok", dec],
      ["encrypt.ok", enc],
      ["reEncrypt.ok", re],
    ] as const) {
      expect(r.status, name).toBe(200);
      expect(shapeOf(r.json), name).toEqual(shapeOf(fixture(name).body));
    }
    const live = fixture("describeKey.ok").body as { KeyMetadata: unknown };
    expect(desc.status).toBe(200);
    expect(shapeOf(desc.json.KeyMetadata)).toEqual(shapeOf(live.KeyMetadata));
    expect(Object.keys(desc.json)).toEqual(["KeyMetadata"]);
    expect(gen.json.KeyOrigin).toBe("AWS_KMS");
    expect(re.json).toMatchObject({
      KeyId: KEY2,
      SourceKeyId: KEY,
      SourceKeyOrigin: "AWS_KMS",
      DestinationKeyOrigin: "AWS_KMS",
    });
  });

  test("AccessDeniedException is a 400 with Message ending in the console link", async () => {
    for (const name of [
      "generateDataKey.accessDenied",
      "generateDataKey.accessDenied.aliasPolicy",
      "generateDataKey.accessDenied.keyringContext",
    ]) {
      const live = fixture(name).body as Record<string, string>;
      expect(String(live.Message), name).toMatch(DENIED);
    }
    for (const fake of [
      createFakeKms({ keys: [KEY], accessDenied: { GenerateDataKey: true } }),
      createFakeKms({ keys: [KEY], aliasPolicy: true }),
    ]) {
      const r = await raw(fake, "GenerateDataKey", {
        KeyId: KEY,
        KeySpec: "AES_256",
      });
      expect(r.status).toBe(400);
      expect(shapeOf(r.json)).toEqual(
        shapeOf(fixture("generateDataKey.accessDenied").body),
      );
      expect(r.json.__type).toBe("AccessDeniedException");
      const m = DENIED.exec(String(r.json.Message));
      expect(m?.[1]).toBe("GenerateDataKey");
      expect(m?.[2]).toBe(KEY);
    }
  });

  test("a disabled key and a key pending deletion answer with the live text", async () => {
    // The live replies name the key KEY2 stands for.
    const fake = createFakeKms({ keys: [KEY2] });
    const asLive = (name: string) => fixture(name).body;
    fake.disableKey(KEY2);
    const off = await raw(fake, "GenerateDataKey", {
      KeyId: KEY2,
      KeySpec: "AES_256",
    });
    expect(off).toEqual({
      status: 400,
      json: asLive("generateDataKey.disabled"),
    });
    fake.scheduleKeyDeletion(KEY2);
    const gone = await raw(fake, "GenerateDataKey", {
      KeyId: KEY2,
      KeySpec: "AES_256",
    });
    expect(gone).toEqual({
      status: 400,
      json: asLive("generateDataKey.pendingDeletion"),
    });
  });

  test("a key ARN sent to another region's endpoint names the ARN's region", async () => {
    const fake = createFakeKms({ keys: [KEY] });
    const r = await raw(
      fake,
      "GenerateDataKey",
      { KeyId: KEY, KeySpec: "AES_256" },
      "us-west-2",
    );
    expect(r).toEqual({
      status: 400,
      json: fixture("generateDataKey.crossRegion").body,
    });
  });

  test("an unsigned request, a wrong context and a wrong pinned key answer as live", async () => {
    const fake = createFakeKms({ keys: [KEY, KEY2] });
    const res = await fake.fetch("https://kms.us-east-1.amazonaws.com/", {
      method: "POST",
      headers: {
        "content-type": "application/x-amz-json-1.1",
        "x-amz-target": "TrentService.DescribeKey",
      },
      body: JSON.stringify({ KeyId: KEY }),
    });
    const unsigned = fixture("unsigned");
    expect({ status: res.status, json: await res.json() }).toEqual({
      status: unsigned.status,
      json: unsigned.body,
    });

    const gen = await raw(fake, "GenerateDataKey", {
      KeyId: KEY,
      KeySpec: "AES_256",
      EncryptionContext: { "cs:keyring": "users" },
    });
    const wrong = await raw(fake, "Decrypt", {
      CiphertextBlob: gen.json.CiphertextBlob,
      EncryptionContext: { "cs:keyring": "other" },
      KeyId: KEY,
    });
    const invalid = fixture("decrypt.invalidCiphertext");
    expect(wrong).toEqual({ status: invalid.status, json: invalid.body });
    const pinned = await raw(fake, "Decrypt", {
      CiphertextBlob: gen.json.CiphertextBlob,
      EncryptionContext: { "cs:keyring": "users" },
      KeyId: KEY2,
    });
    const incorrect = fixture("decrypt.incorrectKey");
    expect(pinned).toEqual({ status: incorrect.status, json: incorrect.body });
  });
});
