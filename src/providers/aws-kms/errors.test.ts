import { describe, expect, test } from "vitest";
import { fixture } from "../../../test/kms.js";
import { classifyKms } from "./errors.js";

const classify = (name: string) => {
  const { status, body } = fixture(name);
  return classifyKms(
    status,
    typeof body === "string" ? body : JSON.stringify(body),
  );
};

const body = (o: unknown) => JSON.stringify(o);

describe("classifyKms", () => {
  test("invalid signature is access_denied", () => {
    expect(classify("encrypt.invalidSignature")).toMatchObject({
      code: "access_denied",
      retry: false,
      awsCode: "InvalidSignatureException",
    });
    for (const name of ["unrecognizedClient", "expiredToken"]) {
      expect(classify(name)).toMatchObject({
        code: "access_denied",
        retry: false,
      });
    }
    expect(
      classifyKms(400, body({ __type: "IncompleteSignature" })),
    ).toMatchObject({ code: "access_denied", retry: false });
  });

  test("unknown code is not retried, unless on a 5xx", () => {
    expect(classify("unknownCode")).toMatchObject({
      code: "kms_unavailable",
      retry: false,
      awsCode: "SomethingNewException",
    });
    // Every 5xx is retried, whatever its AWS code (orchestrator's
    // instruction, 2026-12-24: a coded 5xx is as transient as a bare one).
    expect(
      classifyKms(502, body({ __type: "SomethingNewException" })),
    ).toMatchObject({ code: "kms_unavailable", retry: true, throttled: false });
    expect(classifyKms(502, "")).toMatchObject({
      code: "kms_unavailable",
      retry: true,
    });
  });

  test("every 5xx is retried, a listed final code included", () => {
    for (const status of [500, 502, 503, 504, 599]) {
      for (const awsCode of [
        "",
        "InternalServerException",
        "ServiceUnavailableException",
        "AccessDeniedException",
        "ValidationException",
      ]) {
        const reply = awsCode === "" ? "" : body({ __type: awsCode });
        expect(classifyKms(status, reply), `${status} ${awsCode}`).toEqual(
          expect.objectContaining({
            code: "kms_unavailable",
            retry: true,
            throttled: false,
            awsCode,
          }),
        );
      }
    }
    // A retried code keeps what it becomes once the attempts run out.
    expect(
      classifyKms(500, body({ __type: "KeyUnavailableException" })),
    ).toMatchObject({ code: "key_unavailable", retry: true });
  });

  test("a bare 429 is retried as throttling", () => {
    expect(classifyKms(429, "")).toEqual({
      code: "kms_unavailable",
      retry: true,
      throttled: true,
      awsCode: "",
      message: "",
    });
    // A coded 429 classifies by its code.
    expect(
      classifyKms(429, body({ __type: "ThrottlingException" })),
    ).toMatchObject({ retry: true, throttled: true });
    expect(
      classifyKms(429, body({ __type: "AccessDeniedException" })),
    ).toMatchObject({ code: "access_denied", retry: false });
  });

  test("namespaced __type is sanitised", () => {
    expect(classify("decrypt.invalidCiphertext.namespaced")).toMatchObject({
      code: "integrity",
      retry: false,
      awsCode: "InvalidCiphertextException",
    });
    expect(
      classifyKms(400, body({ __type: "ThrottlingException:http://x#y" })),
    ).toMatchObject({ code: "kms_unavailable", retry: true, throttled: true });
    expect(
      classifyKms(400, body({ __type: "a.b#AccessDeniedException" })).awsCode,
    ).toBe("AccessDeniedException");
  });

  test("the message is message or Message", () => {
    expect(classify("throttling").message).toBe("Rate exceeded");
    expect(classify("decrypt.accessDenied").message).toContain(
      "is not authorized to perform: kms:Decrypt",
    );
    expect(classify("decrypt.invalidCiphertext").message).toBe("");
  });

  test("the code may come from the error-type header", () => {
    expect(classifyKms(400, "", "AccessDeniedException:x")).toMatchObject({
      code: "access_denied",
      awsCode: "AccessDeniedException",
    });
    // The body wins over the header.
    expect(
      classifyKms(400, body({ __type: "ThrottlingException" }), "Other"),
    ).toMatchObject({ awsCode: "ThrottlingException" });
  });

  test("maps each documented code", () => {
    const table: [string, string, boolean][] = [
      ["ThrottlingException", "kms_unavailable", true],
      ["DependencyTimeoutException", "kms_unavailable", true],
      ["KeyUnavailableException", "key_unavailable", true],
      ["KMSInternalException", "kms_unavailable", true],
      ["InternalFailure", "kms_unavailable", true],
      ["ServiceUnavailable", "kms_unavailable", true],
      ["RequestTimeoutException", "kms_unavailable", true],
      ["AccessDeniedException", "access_denied", false],
      ["UnrecognizedClientException", "access_denied", false],
      ["ExpiredTokenException", "access_denied", false],
      ["IncompleteSignature", "access_denied", false],
      ["InvalidSignatureException", "access_denied", false],
      ["NotFoundException", "key_unavailable", false],
      ["DisabledException", "key_unavailable", false],
      ["KMSInvalidStateException", "key_unavailable", false],
      ["InvalidKeyUsageException", "key_unavailable", false],
      ["InvalidCiphertextException", "integrity", false],
      ["IncorrectKeyException", "integrity", false],
      ["ValidationException", "invalid_argument", false],
      ["ValidationError", "invalid_argument", false],
      ["LimitExceededException", "kms_unavailable", false],
    ];
    for (const [awsCode, code, retry] of table) {
      expect(classifyKms(400, body({ __type: awsCode })), awsCode).toEqual(
        expect.objectContaining({ awsCode, code, retry }),
      );
    }
    expect(classify("bare.503")).toMatchObject({
      code: "kms_unavailable",
      retry: true,
      awsCode: "",
    });
    expect(classify("generateDataKey.disabled").code).toBe("key_unavailable");
    expect(classify("decrypt.pendingDeletion").code).toBe("key_unavailable");
    expect(classify("generateDataKey.notFound").code).toBe("key_unavailable");
    expect(classify("validation").code).toBe("invalid_argument");
    expect(classify("limitExceeded")).toMatchObject({
      code: "kms_unavailable",
      retry: false,
    });
  });

  test("an unreadable body classifies by status", () => {
    expect(classifyKms(500, "<html>oops</html>")).toMatchObject({
      code: "kms_unavailable",
      retry: true,
      awsCode: "",
    });
    expect(classifyKms(400, "not json")).toMatchObject({
      code: "kms_unavailable",
      retry: false,
    });
  });
});

describe("classifyKms on the replies recorded live (2026-12-24, us-east-1)", () => {
  test("every live error reply is an HTTP 400", () => {
    for (const name of [
      "generateDataKey.accessDenied",
      "generateDataKey.accessDenied.aliasPolicy",
      "generateDataKey.accessDenied.keyringContext",
      "decrypt.invalidCiphertext",
      "decrypt.incorrectKey",
      "encrypt.invalidSignature",
      "unrecognizedClient",
      "generateDataKey.disabled",
      "generateDataKey.pendingDeletion",
      "generateDataKey.crossRegion",
      "unsigned",
    ]) {
      expect(fixture(name).status, name).toBe(400);
    }
  });

  test("AccessDeniedException reads its capital-M Message, console link and all", () => {
    for (const name of [
      "generateDataKey.accessDenied",
      "generateDataKey.accessDenied.aliasPolicy",
      "generateDataKey.accessDenied.keyringContext",
    ]) {
      const c = classify(name);
      expect(c, name).toMatchObject({
        code: "access_denied",
        retry: false,
        throttled: false,
        awsCode: "AccessDeniedException",
      });
      expect(c.message).toMatch(
        /^User: arn:aws:iam::111122223333:user\/\S+ is not authorized to perform: kms:GenerateDataKey on resource: arn:aws:kms:us-east-1:111122223333:key\/\S+ because no identity-based policy allows the kms:GenerateDataKey action\. Go to https:\/\/\S+\/authorization-details\/\w+ for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: \w+$/,
      );
    }
  });

  test("a key disabled, pending deletion or asked of another region is key_unavailable, not retried", () => {
    expect(classify("generateDataKey.disabled")).toMatchObject({
      code: "key_unavailable",
      retry: false,
      awsCode: "DisabledException",
    });
    expect(classify("generateDataKey.disabled").message).toMatch(
      /^arn:aws:kms:\S+ is disabled\.$/,
    );
    expect(classify("generateDataKey.pendingDeletion")).toMatchObject({
      code: "key_unavailable",
      retry: false,
      awsCode: "KMSInvalidStateException",
    });
    expect(classify("generateDataKey.pendingDeletion").message).toMatch(
      /^arn:aws:kms:\S+ is pending deletion\.$/,
    );
    // A us-east-1 key ARN sent to us-west-2's endpoint: the message names
    // the ARN's region.
    expect(classify("generateDataKey.crossRegion")).toMatchObject({
      code: "key_unavailable",
      retry: false,
      awsCode: "NotFoundException",
      message: "Invalid arn us-east-1",
    });
  });

  test("a wrong context is InvalidCiphertextException with no message: integrity", () => {
    expect(classify("decrypt.invalidCiphertext")).toEqual({
      code: "integrity",
      retry: false,
      throttled: false,
      awsCode: "InvalidCiphertextException",
      message: "",
    });
    expect(classify("decrypt.incorrectKey")).toMatchObject({
      code: "integrity",
      retry: false,
      awsCode: "IncorrectKeyException",
    });
  });

  test("bad credentials are access_denied", () => {
    expect(classify("unrecognizedClient")).toMatchObject({
      code: "access_denied",
      retry: false,
      awsCode: "UnrecognizedClientException",
    });
    const sig = classify("encrypt.invalidSignature");
    expect(sig).toMatchObject({
      code: "access_denied",
      retry: false,
      awsCode: "InvalidSignatureException",
    });
    // KMS quotes the canonical request and the string to sign it expected.
    expect(sig.message).toContain("The Canonical String for this request");
    expect(sig.message).toContain("x-amz-target:TrentService.Encrypt");
  });

  test("an unsigned request is access_denied, not retried", () => {
    // Owner decision, 2026-12-24: a request with no credentials is refused
    // access, not KMS being unavailable.
    expect(classify("unsigned")).toEqual({
      code: "access_denied",
      retry: false,
      throttled: false,
      awsCode: "MissingAuthenticationTokenException",
      message: "Missing Authentication Token",
    });
  });
});
