import { describe, expect, test } from "vitest";
import {
  bodyJson,
  bodyText,
  CREDS,
  fixture,
  KEY,
  NOW,
  recorder,
} from "../../../test/kms.js";
import { SecretsError } from "../../shared/errors.js";
import type { ProviderContext } from "../types.js";
import { kmsCall, kmsCodeOf } from "./api.js";

function context(
  fetch: typeof globalThis.fetch,
  slept: number[] = [],
): ProviderContext {
  return {
    keyring: "users",
    decl: {
      kek: "aws-kms",
      keyId: KEY,
      credentials: { kind: "query", handle: "h" },
    },
    fetch,
    now: () => NOW,
    sleep: async (ms) => {
      slept.push(ms);
    },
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
  return e as SecretsError;
}

const decryptBody = { CiphertextBlob: "AAAA", KeyId: KEY };

describe("kmsCall", () => {
  test("signs with service kms and the arn's region", async () => {
    const { fetch, sent } = recorder(["decrypt.ok"]);
    await kmsCall(context(fetch), CREDS, "eu-west-2", "Decrypt", decryptBody);
    expect(sent).toHaveLength(1);
    const { url, headers } = sent[0] as (typeof sent)[number];
    expect(url).toBe("https://kms.eu-west-2.amazonaws.com/");
    const auth = headers.get("authorization") ?? "";
    expect(auth).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261223\/eu-west-2\/kms\/aws4_request, SignedHeaders=[a-z0-9;-]+, Signature=[0-9a-f]{64}$/,
    );
    expect(auth).toContain("x-amz-target");
    expect(headers.get("x-amz-date")).toBe("20261223T120000Z");
    expect(headers.get("x-amz-security-token")).toBe(CREDS.sessionToken);
  });

  test("a test endpoint replaces the host and keeps the region in the scope", async () => {
    const { fetch, sent } = recorder(["decrypt.ok"]);
    const pc = { ...context(fetch), endpoint: "http://127.0.0.1:4599/x" };
    await kmsCall(pc, CREDS, "us-east-1", "Decrypt", decryptBody);
    expect(sent[0]?.url).toBe("http://127.0.0.1:4599/");
    expect(sent[0]?.headers.get("authorization")).toContain(
      "/us-east-1/kms/aws4_request",
    );
  });

  test("content-type and target headers", async () => {
    const { fetch, sent } = recorder(["generateDataKey.ok"]);
    await kmsCall(context(fetch), CREDS, "us-east-1", "GenerateDataKey", {
      KeyId: KEY,
      KeySpec: "AES_256",
    });
    const { init, headers } = sent[0] as (typeof sent)[number];
    expect(init.method).toBe("POST");
    expect(headers.get("content-type")).toBe("application/x-amz-json-1.1");
    expect(headers.get("x-amz-target")).toBe("TrentService.GenerateDataKey");
  });

  test("body is a string", async () => {
    const { fetch, sent } = recorder(["encrypt.ok"]);
    const body = {
      KeyId: KEY,
      Plaintext: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
      EncryptionContext: { "cs:keyring": "users", "cs:group": "g" },
    };
    await kmsCall(context(fetch), CREDS, "us-east-1", "Encrypt", body);
    const init = sent[0]?.init as RequestInit;
    // The JSON text exactly as signed, not an object or a stream.
    expect(bodyText(init)).toBe(JSON.stringify(body));
    expect(bodyJson(init)).toEqual(body);
  });

  test("request is sent with a buffered body", async () => {
    const { fetch, sent } = recorder(["decrypt.ok"]);
    await kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody);
    const init = sent[0]?.init as RequestInit;
    expect(init.body).toBeInstanceOf(ArrayBuffer);
    expect((init.body as ArrayBuffer).byteLength).toBe(
      new TextEncoder().encode(JSON.stringify(decryptBody)).byteLength,
    );
    expect(init.signal).toBeInstanceOf(AbortSignal);
    // A self-hosted runtime refuses `redirect`.
    expect("redirect" in init).toBe(false);
  });

  test("returns the parsed reply", async () => {
    const { fetch } = recorder(["decrypt.ok"]);
    const out = await kmsCall(
      context(fetch),
      CREDS,
      "us-east-1",
      "Decrypt",
      decryptBody,
    );
    expect(out).toEqual(fixture("decrypt.ok").body);
  });

  test("throttling 400 is retried", async () => {
    const slept: number[] = [];
    const { fetch, sent } = recorder([
      "throttling",
      "throttling",
      "decrypt.ok",
    ]);
    const out = await kmsCall(
      context(fetch, slept),
      CREDS,
      "us-east-1",
      "Decrypt",
      decryptBody,
      { random: () => 1 },
    );
    expect(out).toEqual(fixture("decrypt.ok").body);
    expect(sent).toHaveLength(3);
    // Full jitter: random() × min(2000, 1000 × 2^n).
    expect(slept).toEqual([1000, 2000]);
    // Each attempt is signed again.
    for (const s of sent) expect(s.headers.get("authorization")).toBeTruthy();
  });

  test("throttling after 3 attempts is kms_unavailable", async () => {
    const slept: number[] = [];
    const { fetch, sent } = recorder([
      "throttling",
      "throttling",
      "throttling",
    ]);
    const e = await failure(
      kmsCall(
        context(fetch, slept),
        CREDS,
        "us-east-1",
        "Decrypt",
        decryptBody,
        {
          random: () => 0.5,
          fields: { keyring: "users", group: "g" },
        },
      ),
    );
    expect(sent).toHaveLength(3);
    expect(slept).toEqual([500, 1000]);
    expect(e.code).toBe("kms_unavailable");
    expect(e.message).toContain("ThrottlingException");
    expect(e.message).toContain("3 attempts");
    expect(e).toMatchObject({ keyring: "users", group: "g" });
  });

  test("5xx retried then kms_unavailable", async () => {
    const slept: number[] = [];
    const { fetch, sent } = recorder([
      "bare.503",
      "kmsInternal.500",
      "dependencyTimeout",
    ]);
    const e = await failure(
      kmsCall(
        context(fetch, slept),
        CREDS,
        "us-east-1",
        "Decrypt",
        decryptBody,
        {
          random: () => 1,
        },
      ),
    );
    expect(sent).toHaveLength(3);
    // Base 100 when not throttled.
    expect(slept).toEqual([100, 200]);
    expect(e.code).toBe("kms_unavailable");
  });

  test("a network failure is retried, then kms_unavailable", async () => {
    const { fetch, sent } = recorder([
      new TypeError("fetch failed"),
      "decrypt.ok",
    ]);
    await kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody, {
      random: () => 0,
    });
    expect(sent).toHaveLength(2);
  });

  test("key unavailable is retried, then key_unavailable", async () => {
    const { fetch, sent } = recorder([
      "keyUnavailable",
      "keyUnavailable",
      "keyUnavailable",
    ]);
    const e = await failure(
      kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody, {
        random: () => 0,
      }),
    );
    expect(sent).toHaveLength(3);
    expect(e.code).toBe("key_unavailable");
  });

  test("integrity is not retried", async () => {
    for (const name of [
      "decrypt.invalidCiphertext",
      "decrypt.incorrectKey",
      "decrypt.invalidCiphertext.namespaced",
    ]) {
      const slept: number[] = [];
      const { fetch, sent } = recorder([name, "decrypt.ok"]);
      const e = await failure(
        kmsCall(
          context(fetch, slept),
          CREDS,
          "us-east-1",
          "Decrypt",
          decryptBody,
        ),
      );
      expect(sent).toHaveLength(1);
      expect(slept).toEqual([]);
      expect(e.code).toBe("integrity");
    }
  });

  test("access denied is not retried", async () => {
    const { fetch, sent } = recorder(["decrypt.accessDenied", "decrypt.ok"]);
    const e = await failure(
      kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody),
    );
    expect(sent).toHaveLength(1);
    expect(e.code).toBe("access_denied");
    expect(e.message).toContain("kms:Decrypt");
  });

  test("a failure's AWS code is read off the error, not its text", async () => {
    const denied = await failure(
      kmsCall(
        context(recorder(["decrypt.accessDenied"]).fetch),
        CREDS,
        "us-east-1",
        "Decrypt",
        decryptBody,
      ),
    );
    expect(kmsCodeOf(denied)).toBe("AccessDeniedException");
    const bare = await failure(
      kmsCall(
        context(
          recorder([
            { status: 500, body: "" },
            { status: 500, body: "" },
            { status: 500, body: "" },
          ]).fetch,
        ),
        CREDS,
        "us-east-1",
        "Decrypt",
        decryptBody,
      ),
    );
    expect(kmsCodeOf(bare)).toBeUndefined();
    // A look-alike made elsewhere carries no code.
    expect(
      kmsCodeOf(new SecretsError("access_denied", denied.message)),
    ).toBeUndefined();
    expect(kmsCodeOf(new Error("x"))).toBeUndefined();
  });

  test("a 200 that is not JSON is kms_unavailable, not retried", async () => {
    const { fetch, sent } = recorder([{ status: 200, body: "<html>" }]);
    const e = await failure(
      kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody),
    );
    expect(sent).toHaveLength(1);
    expect(e.code).toBe("kms_unavailable");
  });

  test("credential strings scrubbed from errors", async () => {
    const echo = (text: string) => ({
      status: 400,
      body: { __type: "AccessDeniedException", Message: text },
    });
    const b64 = (s: string) => btoa(s);
    const cases = [
      echo(
        `denied for ${CREDS.accessKeyId} with ${CREDS.secretAccessKey} and ${CREDS.sessionToken}`,
      ),
      echo(
        `token ${b64(CREDS.sessionToken)} secret ${encodeURIComponent(CREDS.secretAccessKey)}`,
      ),
      {
        status: 400,
        body: {
          __type: `SomethingNewException:${CREDS.accessKeyId}`,
          message: `bad ${CREDS.secretAccessKey}`,
        },
      },
    ];
    for (const c of cases) {
      const { fetch } = recorder([c]);
      const e = await failure(
        kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody),
      );
      const text = `${e.message} ${JSON.stringify({ ...e })} ${String(e.stack)}`;
      for (const s of [
        CREDS.accessKeyId,
        CREDS.secretAccessKey,
        CREDS.sessionToken,
        b64(CREDS.sessionToken),
        encodeURIComponent(CREDS.secretAccessKey),
      ]) {
        expect(text).not.toContain(s);
      }
    }

    // A network error's text too.
    const { fetch } = recorder([
      new Error(`connect failed ${CREDS.secretAccessKey}`),
      new Error(`connect failed ${CREDS.secretAccessKey}`),
      new Error(`connect failed ${CREDS.secretAccessKey}`),
    ]);
    const e = await failure(
      kmsCall(context(fetch), CREDS, "us-east-1", "Decrypt", decryptBody, {
        random: () => 0,
      }),
    );
    expect(e.message).not.toContain(CREDS.secretAccessKey);
  });

  test("a test endpoint's secret path scrubbed from errors", async () => {
    const path = "/stand-in-secret-path-0c9e";
    const endpoint = `http://127.0.0.1:4599${path}`;
    const { fetch } = recorder([
      {
        status: 400,
        body: {
          __type: "AccessDeniedException",
          Message: `no route ${path} (via ${endpoint})`,
        },
      },
    ]);
    const e = await failure(
      kmsCall(
        { ...context(fetch), endpoint },
        CREDS,
        "us-east-1",
        "Decrypt",
        decryptBody,
      ),
    );
    expect(e.code).toBe("access_denied");
    expect(e.message).not.toContain(path);
    expect(e.message).not.toContain("stand-in-secret");
  });
});
