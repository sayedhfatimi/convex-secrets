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

  test("unknown code is not retried", () => {
    expect(classify("unknownCode")).toMatchObject({
      code: "kms_unavailable",
      retry: false,
      awsCode: "SomethingNewException",
    });
    // An unlisted code is final even on a 5xx: only a bare 5xx (no AWS
    // code) is retried.
    expect(
      classifyKms(502, body({ __type: "SomethingNewException" })),
    ).toMatchObject({ code: "kms_unavailable", retry: false });
    expect(classifyKms(502, "")).toMatchObject({
      code: "kms_unavailable",
      retry: true,
    });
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
