import { afterEach, describe, expect, test } from "vitest";
import {
  bodyJson,
  CREDS,
  EU_KEY,
  fixture,
  KEY,
  KEY2,
  NOW,
  recorder,
} from "../../../test/kms.js";
import { fromBase64, toBase64 } from "../../crypto/bytes.js";
import { SecretsError } from "../../shared/errors.js";
import type {
  Credentials,
  KeyringConfig,
  Purpose,
} from "../../shared/types.js";
import { providerFor, resetProviders } from "../registry.js";
import type { ProviderContext } from "../types.js";
import { causesFor } from "./causes.js";
import { encryptionContext, kmsProvider } from "./index.js";

const decl: KeyringConfig = {
  kek: "aws-kms",
  keyId: KEY,
  credentials: { kind: "action", handle: "h" },
  context: { app: "demo", instance: "pub_123" },
};
const b = { tenant: "t1", group: "user:abc", keyring: "users" };

type Asked = { purpose: Purpose; key: string; tenant?: string };

function context(
  fetch: typeof globalThis.fetch,
  creds: Credentials = CREDS,
  asked: Asked[] = [],
): ProviderContext {
  return {
    keyring: "users",
    decl,
    fetch,
    credentials: async (purpose, key, tenant) => {
      asked.push({ purpose, key, ...(tenant === undefined ? {} : { tenant }) });
      return creds;
    },
    now: () => NOW,
    sleep: async () => {},
  };
}

async function failure(p: Promise<unknown>): Promise<SecretsError> {
  const e = await p.then(
    () => {
      throw new Error("expected a rejection");
    },
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(SecretsError);
  const err = e as SecretsError;
  const text = `${err.message} ${JSON.stringify({ ...err })}`;
  for (const s of [
    CREDS.accessKeyId,
    CREDS.secretAccessKey,
    CREDS.sessionToken,
  ])
    expect(text).not.toContain(s);
  return err;
}

const okBody = (name: string) => fixture(name).body as Record<string, string>;

afterEach(() => resetProviders());

describe("kmsProvider", () => {
  test("runs only in actions, and is the built-in aws-kms provider", () => {
    expect(kmsProvider.inTransaction).toBe(false);
    expect(providerFor("aws-kms")).toBe(kmsProvider);
  });

  test("context carries cs: keys and fixed entries", async () => {
    expect(encryptionContext(b, decl)).toEqual({
      "cs:keyring": "users",
      "cs:group": "user:abc",
      "cs:tenant": "t1",
      app: "demo",
      instance: "pub_123",
    });
    expect(
      encryptionContext(
        { group: "g", keyring: "system" },
        { ...decl, context: undefined },
      ),
    ).toEqual({ "cs:keyring": "system", "cs:group": "g" });

    // And it is what each call sends.
    const { fetch, sent } = recorder([
      "generateDataKey.ok",
      "encrypt.ok",
      "decrypt.ok",
      "reEncrypt.ok",
    ]);
    const pc = context(fetch);
    const made = await kmsProvider.generate(pc, b);
    await kmsProvider.wrap(pc, b, made.dek);
    await kmsProvider.unwrap(pc, b, made);
    await kmsProvider.rekey({ ...pc, decl: { ...decl, keyId: KEY2 } }, b, made);
    const want = encryptionContext(b, decl);
    expect(bodyJson(sent[0]?.init as RequestInit).EncryptionContext).toEqual(
      want,
    );
    expect(bodyJson(sent[1]?.init as RequestInit).EncryptionContext).toEqual(
      want,
    );
    expect(bodyJson(sent[2]?.init as RequestInit).EncryptionContext).toEqual(
      want,
    );
    const re = bodyJson(sent[3]?.init as RequestInit);
    expect(re.SourceEncryptionContext).toEqual(want);
    expect(re.DestinationEncryptionContext).toEqual(want);
  });

  test("fixed entries can't overwrite the component's cs: entries", () => {
    // A recorded config that bypassed the client's checks.
    const bad: KeyringConfig = {
      ...decl,
      context: {
        "cs:keyring": "other",
        "cs:group": "other",
        "cs:tenant": "other",
        app: "demo",
      },
    };
    expect(encryptionContext(b, bad)).toEqual({
      "cs:keyring": "users",
      "cs:group": "user:abc",
      "cs:tenant": "t1",
      app: "demo",
    });
    // With no tenant, no fixed cs: key gets through, in any letter case.
    const sly: KeyringConfig = {
      ...decl,
      context: { "cs:tenant": "t9", "CS:Other": "x", "Cs:x": "y", app: "demo" },
    };
    expect(encryptionContext({ group: "g", keyring: "users" }, sly)).toEqual({
      "cs:keyring": "users",
      "cs:group": "g",
      app: "demo",
    });
  });

  test("generate stores the response arn", async () => {
    // The reply names KEY2 although KEY was asked for: the reply wins.
    const reply = fixture("generateDataKey.ok");
    (reply.body as Record<string, string>).KeyId = KEY2;
    const { fetch, sent } = recorder([reply]);
    const asked: Asked[] = [];
    const made = await kmsProvider.generate(context(fetch, CREDS, asked), b);
    expect(bodyJson(sent[0]?.init as RequestInit)).toEqual({
      KeyId: KEY,
      KeySpec: "AES_256",
      EncryptionContext: encryptionContext(b, decl),
    });
    expect(sent[0]?.headers.get("x-amz-target")).toBe(
      "TrentService.GenerateDataKey",
    );
    expect(made.kek).toEqual({ kind: "aws-kms", keyArn: KEY2 });
    expect(made.wrappedDek).toBe(okBody("generateDataKey.ok").CiphertextBlob);
    expect(made.dek).toEqual(
      fromBase64(okBody("generateDataKey.ok").Plaintext),
    );
    expect(made.dek).toHaveLength(32);
    expect(asked).toEqual([{ purpose: "generate", key: KEY, tenant: "t1" }]);
  });

  test("the credentials' key arn is the target of new wraps", async () => {
    const { fetch, sent } = recorder(["generateDataKey.ok", "encrypt.ok"]);
    const pc = context(fetch, { ...CREDS, keyArn: KEY2 });
    await kmsProvider.generate(pc, b);
    const dek = new Uint8Array(32).fill(7);
    const w = await kmsProvider.wrap(pc, b, dek);
    expect(bodyJson(sent[0]?.init as RequestInit).KeyId).toBe(KEY2);
    const enc = bodyJson(sent[1]?.init as RequestInit);
    expect(enc).toEqual({
      KeyId: KEY2,
      Plaintext: toBase64(dek),
      EncryptionContext: encryptionContext(b, decl),
    });
    expect(sent[1]?.headers.get("x-amz-target")).toBe("TrentService.Encrypt");
    expect(w).toEqual({
      wrappedDek: okBody("encrypt.ok").CiphertextBlob,
      kek: { kind: "aws-kms", keyArn: okBody("encrypt.ok").KeyId },
    });
  });

  test("unwrap pins the stored arn", async () => {
    // The keyring now names KEY and the credentials offer KEY2; the group
    // was wrapped under EU_KEY, so Decrypt goes to eu-west-2 pinned to it.
    const { fetch, sent } = recorder(["decrypt.ok"]);
    const asked: Asked[] = [];
    const pc = context(fetch, { ...CREDS, keyArn: KEY2 }, asked);
    const w = {
      wrappedDek: okBody("generateDataKey.ok").CiphertextBlob,
      kek: { kind: "aws-kms" as const, keyArn: EU_KEY },
    };
    const dek = await kmsProvider.unwrap(pc, b, w);
    expect(dek).toEqual(fromBase64(okBody("decrypt.ok").Plaintext));
    expect(sent[0]?.url).toBe("https://kms.eu-west-2.amazonaws.com/");
    expect(sent[0]?.headers.get("authorization")).toContain(
      "/eu-west-2/kms/aws4_request",
    );
    expect(sent[0]?.headers.get("x-amz-target")).toBe("TrentService.Decrypt");
    expect(bodyJson(sent[0]?.init as RequestInit)).toEqual({
      CiphertextBlob: w.wrappedDek,
      EncryptionContext: encryptionContext(b, decl),
      KeyId: EU_KEY,
    });
    expect(asked).toEqual([{ purpose: "unwrap", key: EU_KEY, tenant: "t1" }]);
  });

  test("unwrap of a wrapping that is not KMS is integrity", async () => {
    const { fetch, sent } = recorder([]);
    const e = await failure(
      kmsProvider.unwrap(context(fetch), b, {
        wrappedDek: "AAAA",
        kek: { kind: "env", version: 1 },
      }),
    );
    expect(e.code).toBe("integrity");
    expect(sent).toHaveLength(0);
  });

  test("a plaintext that is not 32 bytes is integrity", async () => {
    const reply = fixture("decrypt.ok");
    (reply.body as Record<string, string>).Plaintext = toBase64(
      new Uint8Array(16),
    );
    const { fetch } = recorder([reply]);
    const e = await failure(
      kmsProvider.unwrap(context(fetch), b, {
        wrappedDek: "AAAA",
        kek: { kind: "aws-kms", keyArn: KEY },
      }),
    );
    expect(e.code).toBe("integrity");
    expect(e).toMatchObject(b);
  });

  test("rekey re-encrypts in one call under one context", async () => {
    const { fetch, sent } = recorder(["reEncrypt.ok"]);
    const asked: Asked[] = [];
    const w = {
      wrappedDek: okBody("generateDataKey.ok").CiphertextBlob,
      kek: { kind: "aws-kms" as const, keyArn: KEY },
    };
    const out = await kmsProvider.rekey(
      { ...context(fetch, CREDS, asked), decl: { ...decl, keyId: KEY2 } },
      b,
      w,
    );
    const ctx = encryptionContext(b, decl);
    expect(bodyJson(sent[0]?.init as RequestInit)).toEqual({
      CiphertextBlob: w.wrappedDek,
      SourceKeyId: KEY,
      SourceEncryptionContext: ctx,
      DestinationKeyId: KEY2,
      DestinationEncryptionContext: ctx,
    });
    expect(sent[0]?.headers.get("x-amz-target")).toBe("TrentService.ReEncrypt");
    expect(out).toEqual({
      wrappedDek: okBody("reEncrypt.ok").CiphertextBlob,
      kek: { kind: "aws-kms", keyArn: KEY2 },
    });
    expect(asked).toEqual([{ purpose: "rewrap", key: KEY2, tenant: "t1" }]);
  });

  test("a GenerateDataKey plaintext that is not 32 bytes is a malformed reply", async () => {
    const reply = fixture("generateDataKey.ok");
    (reply.body as Record<string, string>).Plaintext = toBase64(
      new Uint8Array(16),
    );
    const { fetch } = recorder([reply]);
    const e = await failure(kmsProvider.generate(context(fetch), b));
    expect(e.code).toBe("kms_unavailable");
    expect(e.message).toContain("Plaintext");
    expect(e).toMatchObject(b);
  });

  test("rekey targets the credentials' key arn when it shares the source's home", async () => {
    // The keyring names EU_KEY, but the tenant's credentials return KEY2, in
    // the source's region and account: ReEncrypt goes to KEY2.
    const { fetch, sent } = recorder(["reEncrypt.ok"]);
    const asked: Asked[] = [];
    const out = await kmsProvider.rekey(
      {
        ...context(fetch, { ...CREDS, keyArn: KEY2 }, asked),
        decl: { ...decl, keyId: EU_KEY },
      },
      b,
      { wrappedDek: "AAAA", kek: { kind: "aws-kms", keyArn: KEY } },
    );
    expect(asked).toEqual([{ purpose: "rewrap", key: EU_KEY, tenant: "t1" }]);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.url).toBe("https://kms.us-east-1.amazonaws.com/");
    expect(bodyJson(sent[0]?.init as RequestInit).DestinationKeyId).toBe(KEY2);
    expect(out?.kek).toEqual({ kind: "aws-kms", keyArn: KEY2 });
  });

  test("rekey to a key in another region is Decrypt under the stored key, then Encrypt", async () => {
    const encrypted = fixture("encrypt.ok");
    (encrypted.body as Record<string, string>).KeyId = EU_KEY;
    const { fetch, sent } = recorder(["decrypt.ok", encrypted]);
    const asked: Asked[] = [];
    const out = await kmsProvider.rekey(
      context(fetch, { ...CREDS, keyArn: EU_KEY }, asked),
      b,
      { wrappedDek: "AAAA", kek: { kind: "aws-kms", keyArn: KEY } },
    );
    expect(sent.map((s) => [s.url, s.headers.get("x-amz-target")])).toEqual([
      ["https://kms.us-east-1.amazonaws.com/", "TrentService.Decrypt"],
      ["https://kms.eu-west-2.amazonaws.com/", "TrentService.Encrypt"],
    ]);
    expect(bodyJson(sent[1]?.init as RequestInit)).toEqual({
      KeyId: EU_KEY,
      Plaintext: okBody("decrypt.ok").Plaintext,
      EncryptionContext: encryptionContext(b, decl),
    });
    expect(asked).toEqual([
      { purpose: "rewrap", key: KEY, tenant: "t1" },
      { purpose: "unwrap", key: KEY, tenant: "t1" },
      { purpose: "wrap", key: EU_KEY, tenant: "t1" },
    ]);
    expect(out).toEqual({
      wrappedDek: okBody("encrypt.ok").CiphertextBlob,
      kek: { kind: "aws-kms", keyArn: EU_KEY },
    });
  });

  test("rekey to a key in another account, same region, is Decrypt then Encrypt", async () => {
    const OTHER_ACCOUNT_KEY =
      "arn:aws:kms:us-east-1:444455556666:key/22223333-4444-5555-6666-777788889999";
    const encrypted = fixture("encrypt.ok");
    (encrypted.body as Record<string, string>).KeyId = OTHER_ACCOUNT_KEY;
    const { fetch, sent } = recorder(["decrypt.ok", encrypted]);
    const out = await kmsProvider.rekey(
      { ...context(fetch), decl: { ...decl, keyId: OTHER_ACCOUNT_KEY } },
      b,
      { wrappedDek: "AAAA", kek: { kind: "aws-kms", keyArn: KEY } },
    );
    expect(sent.map((s) => [s.url, s.headers.get("x-amz-target")])).toEqual([
      ["https://kms.us-east-1.amazonaws.com/", "TrentService.Decrypt"],
      ["https://kms.us-east-1.amazonaws.com/", "TrentService.Encrypt"],
    ]);
    expect(bodyJson(sent[0]?.init as RequestInit).KeyId).toBe(KEY);
    expect(bodyJson(sent[1]?.init as RequestInit).KeyId).toBe(
      OTHER_ACCOUNT_KEY,
    );
    expect(out?.kek).toEqual({ kind: "aws-kms", keyArn: OTHER_ACCOUNT_KEY });
  });

  test("rekey of a group already under the target makes no call", async () => {
    const { fetch, sent } = recorder([]);
    const out = await kmsProvider.rekey(context(fetch), b, {
      wrappedDek: "AAAA",
      kek: { kind: "aws-kms", keyArn: KEY },
    });
    expect(out).toBeNull();
    expect(sent).toHaveLength(0);
  });

  test("access denied carries causes", async () => {
    const { fetch } = recorder(["generateDataKey.accessDenied"]);
    const e = await failure(kmsProvider.generate(context(fetch), b));
    expect(e.code).toBe("access_denied");
    expect(e).toMatchObject(b);
    expect(e.message).toContain("GenerateDataKey");
    const causes = e.causes ?? [];
    expect(causes.length).toBeGreaterThanOrEqual(5);
    expect(causes.join("\n")).toContain("alias ARN");
    expect(causes.join("\n")).toContain("cs:keyring");
    expect(causes.join("\n")).toContain("kms:GenerateDataKey");
    expect(causes.join("\n")).toContain("enable IAM policies");
    expect(causes.join("\n")).toContain("another AWS account");
  });

  test("a missing credentials callback is credentials_failed", async () => {
    const { fetch, sent } = recorder([]);
    const { credentials: _, ...pc } = context(fetch);
    const e = await failure(kmsProvider.generate(pc, b));
    expect(e.code).toBe("credentials_failed");
    expect(sent).toHaveLength(0);
  });

  test("a credential with a control character or surrounding whitespace is credentials_failed", async () => {
    const spoil = [
      (s: string) => `${s}\n`,
      (s: string) => `${s.slice(0, 4)}\n${s.slice(4)}`,
      (s: string) => ` ${s}`,
      (s: string) => `${s}\u0000`,
    ];
    for (const field of [
      "accessKeyId",
      "secretAccessKey",
      "sessionToken",
    ] as const) {
      for (const f of spoil) {
        const creds = { ...CREDS, [field]: f(CREDS[field]) };
        const { fetch, sent } = recorder(["generateDataKey.ok"]);
        const e = await failure(kmsProvider.generate(context(fetch, creds), b));
        expect(e.code, field).toBe("credentials_failed");
        expect(sent, field).toHaveLength(0);
        expect(e.cause).toBeUndefined();
        const text = `${e.message} ${JSON.stringify({ ...e })} ${String(e.stack)}`;
        for (const s of [
          CREDS.accessKeyId,
          CREDS.secretAccessKey,
          CREDS.sessionToken,
          CREDS[field].slice(4),
        ]) {
          expect(text).not.toContain(s);
        }
      }
    }
  });

  test("a callback's own error text is not passed on", async () => {
    const { fetch } = recorder([]);
    const pc: ProviderContext = {
      ...context(fetch),
      credentials: async () => {
        throw new Error(`boom ${CREDS.secretAccessKey}`);
      },
    };
    const e = await failure(kmsProvider.generate(pc, b));
    expect(e.code).toBe("credentials_failed");
    expect(e.message).not.toContain("boom");
  });
});

describe("kmsProvider on the replies recorded live (2026-12-24, us-east-1)", () => {
  test("extra reply fields are tolerated and never stored", async () => {
    // The live replies carry fields the assumed ones lacked.
    expect(okBody("generateDataKey.ok").KeyOrigin).toBe("AWS_KMS");
    expect(okBody("decrypt.ok").KeyOrigin).toBe("AWS_KMS");
    const re = okBody("reEncrypt.ok");
    for (const f of [
      "SourceKeyMaterialId",
      "DestinationKeyMaterialId",
      "SourceKeyOrigin",
      "DestinationKeyOrigin",
    ]) {
      expect(typeof re[f], f).toBe("string");
    }

    const { fetch } = recorder([
      "generateDataKey.ok",
      "decrypt.ok",
      "encrypt.ok",
      "reEncrypt.ok",
    ]);
    const pc = context(fetch);
    const made = await kmsProvider.generate(pc, b);
    expect(Object.keys(made).sort()).toEqual(["dek", "kek", "wrappedDek"]);
    expect(made.kek).toEqual({ kind: "aws-kms", keyArn: KEY });
    expect(made.dek).toHaveLength(32);
    const dek = await kmsProvider.unwrap(pc, b, made);
    expect(dek).toEqual(made.dek);
    const wrapped = await kmsProvider.wrap(pc, b, dek);
    expect(wrapped).toEqual({
      wrappedDek: okBody("encrypt.ok").CiphertextBlob,
      kek: { kind: "aws-kms", keyArn: KEY2 },
    });
    const moved = await kmsProvider.rekey(
      { ...pc, decl: { ...decl, keyId: KEY2 } },
      b,
      made,
    );
    expect(moved).toEqual({
      wrappedDek: re.CiphertextBlob,
      kek: { kind: "aws-kms", keyArn: KEY2 },
    });
  });

  test("check reads DescribeKey with a fractional CreationDate", async () => {
    const meta = (fixture("describeKey.ok").body as { KeyMetadata: object })
      .KeyMetadata as Record<string, unknown>;
    expect(meta.CreationDate).toBe(1798069065.058);
    const { fetch } = recorder([
      "describeKey.ok",
      "generateDataKey.ok",
      "decrypt.ok",
    ]);
    const report = await kmsProvider.check?.(context(fetch));
    expect(report?.ok).toBe(true);
    expect(report?.steps.find((s) => s.step === "describe key")).toEqual({
      step: "describe key",
      ok: true,
      detail: `${KEY}: Enabled, ENCRYPT_DECRYPT, SYMMETRIC_DEFAULT`,
    });
  });

  test("an alias policy and a context mismatch read as the same refusal", async () => {
    const reports: unknown[] = [];
    for (const name of [
      "generateDataKey.accessDenied",
      "generateDataKey.accessDenied.aliasPolicy",
      "generateDataKey.accessDenied.keyringContext",
    ]) {
      const { fetch } = recorder(["describeKey.ok", name]);
      const report = await kmsProvider.check?.(context(fetch));
      expect(report?.ok, name).toBe(false);
      const step = report?.steps.at(-1);
      expect(step?.step).toBe("generate data key");
      expect(step?.detail).toMatch(/^access_denied: KMS GenerateDataKey/);
      expect(report?.causes?.[0]).toContain("alias ARN");
      expect(report?.causes?.[1]).toContain("cs:keyring");
      reports.push({
        code: step?.detail?.split(":")[0],
        causes: report?.causes,
      });
    }
    expect(reports[1]).toEqual(reports[0]);
    expect(reports[2]).toEqual(reports[0]);
  });

  test("a key disabled, pending deletion or in another region fails check as key_unavailable", async () => {
    for (const name of [
      "generateDataKey.disabled",
      "generateDataKey.pendingDeletion",
      "generateDataKey.crossRegion",
    ]) {
      const { fetch } = recorder(["describeKey.ok", name]);
      const report = await kmsProvider.check?.(context(fetch));
      expect(report?.ok, name).toBe(false);
      expect(report?.steps.at(-1)?.detail).toMatch(/^key_unavailable: /);
      expect(report?.causes).toBeUndefined();
      // `missing` counts the groups on the key the probe asked for.
      const missing = report ? kmsProvider.missing?.(report) : null;
      expect(missing?.({ kind: "aws-kms", keyArn: KEY })).toBe(true);
    }
  });

  test("a wrong context on unwrap is the wrapped DEK's integrity failure", async () => {
    const { fetch, sent } = recorder(["decrypt.invalidCiphertext"]);
    const e = await failure(
      kmsProvider.unwrap(context(fetch), b, {
        wrappedDek: okBody("generateDataKey.ok").CiphertextBlob,
        kek: { kind: "aws-kms", keyArn: KEY },
      }),
    );
    expect(sent).toHaveLength(1);
    expect(e.code).toBe("integrity");
    expect(e.message).toContain('the data key of group "user:abc"');
  });
});

describe("causesFor", () => {
  test("ranks the likely fixes for a denial", () => {
    const c = causesFor("Decrypt", "AccessDeniedException", "");
    expect(c[0]).toContain("alias ARN");
    expect(c.some((s) => s.includes("kms:Decrypt"))).toBe(true);
    const re = causesFor("ReEncrypt", "AccessDeniedException", "").join("\n");
    expect(re).toContain("kms:ReEncryptFrom");
    expect(re).toContain("kms:ReEncryptTo");
  });

  test("DescribeKey denials name its own statement", () => {
    const c = causesFor("DescribeKey", "AccessDeniedException", "");
    expect(c[0]).toContain("DescribeKey");
    expect(c.join("\n")).not.toContain("cs:keyring");
  });

  test("an explicit deny comes first", () => {
    const c = causesFor(
      "Decrypt",
      "AccessDeniedException",
      "... with an explicit deny in a service control policy",
    );
    expect(c[0]).toContain("explicit deny");
  });

  test("signature and token failures point at the credentials", () => {
    for (const code of [
      "UnrecognizedClientException",
      "InvalidSignatureException",
      "ExpiredTokenException",
      "IncompleteSignature",
    ]) {
      const c = causesFor("Decrypt", code, "");
      expect(c.length).toBeGreaterThan(0);
      expect(c.join("\n")).not.toContain("alias ARN");
    }
  });

  test("not a denial: no causes", () => {
    expect(causesFor("Decrypt", "ThrottlingException", "")).toEqual([]);
  });
});
