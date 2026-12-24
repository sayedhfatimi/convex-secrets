// The JSON error parser is ported from convex-fleet 0.6.0
// (src/providers/aws/errors.ts, `parseJsonError`), same author, Apache-2.0,
// and corrected: a `__type` is cut at `:` as well as after `#`.
import type { ErrorCode } from "../../shared/errors.js";

/** What a KMS error reply means for the caller. */
export type KmsClass = {
  code: ErrorCode;
  /** Worth another attempt (throttling, a timeout, an internal error, any 5xx, a bare 429). */
  retry: boolean;
  /** A throttling reply: retried on the longer base. */
  throttled: boolean;
  /** The sanitised AWS code, `""` when the reply carried none. */
  awsCode: string;
  /** AWS's message, `""` when none (not yet scrubbed: the caller scrubs). */
  message: string;
};

/**
 * An awsJson1_1 `__type` (or `X-Amzn-Errortype`) as a bare code: anything
 * after a `:` is cut, then any namespace before a `#`
 * (`com.amazonaws.kms#InvalidCiphertextException:http://…` →
 * `InvalidCiphertextException`); then only a code's characters are kept, at
 * most 128.
 */
export function sanitizeType(type: string): string {
  const cut = type.split(":")[0] ?? "";
  const code = cut.split("#").pop() ?? "";
  return code.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 128);
}

/**
 * The code and message of a KMS error body: `__type` and `message` (or
 * `Message`). The error-type header stands in for a body without a code.
 * Anything unreadable gives what it can.
 */
export function parseKmsError(
  body: string,
  headerType?: string | null,
): { code: string; message: string } {
  let code = "";
  let message = "";
  try {
    const o: unknown = JSON.parse(body);
    if (typeof o === "object" && o !== null) {
      const r = o as Record<string, unknown>;
      if (typeof r.__type === "string") code = sanitizeType(r.__type);
      if (typeof r.message === "string") message = r.message;
      else if (typeof r.Message === "string") message = r.Message;
    }
  } catch {
    // Not JSON (a proxy's page, an empty 5xx): the status still classifies.
  }
  if (code === "" && typeof headerType === "string") {
    code = sanitizeType(headerType);
  }
  return { code, message };
}

/** Retried at any status, and what each becomes once the attempts run out. */
const RETRIED: Record<string, ErrorCode> = {
  ThrottlingException: "kms_unavailable",
  DependencyTimeoutException: "kms_unavailable",
  KeyUnavailableException: "key_unavailable",
  KMSInternalException: "kms_unavailable",
  InternalFailure: "kms_unavailable",
  ServiceUnavailable: "kms_unavailable",
  RequestTimeoutException: "kms_unavailable",
};

/** Never retried, unless on a 5xx (which shouldn't happen). */
const FINAL: Record<string, ErrorCode> = {
  AccessDeniedException: "access_denied",
  UnrecognizedClientException: "access_denied",
  ExpiredTokenException: "access_denied",
  IncompleteSignature: "access_denied",
  InvalidSignatureException: "access_denied",
  MissingAuthenticationTokenException: "access_denied",
  NotFoundException: "key_unavailable",
  DisabledException: "key_unavailable",
  KMSInvalidStateException: "key_unavailable",
  InvalidKeyUsageException: "key_unavailable",
  InvalidCiphertextException: "integrity",
  IncorrectKeyException: "integrity",
  ValidationException: "invalid_argument",
  ValidationError: "invalid_argument",
  LimitExceededException: "kms_unavailable",
};

/**
 * A KMS error reply classified by its `__type` code (`ThrottlingException`
 * is an HTTP 400, so the status alone never decides). A listed retried code
 * is retried at any status. Every 5xx is retried whatever its code (a coded
 * 5xx is as transient as a bare one), as `kms_unavailable` once the attempts
 * run out; so is a bare 429 (no AWS code), on the throttling base. Below
 * 500, a listed final code is final, and so is a code with no entry, as
 * `kms_unavailable`.
 */
export function classifyKms(
  status: number,
  body: string,
  headerType?: string | null,
): KmsClass {
  const { code: awsCode, message } = parseKmsError(body, headerType);
  const base = { awsCode, message };
  const retried = Object.hasOwn(RETRIED, awsCode)
    ? RETRIED[awsCode]
    : undefined;
  if (retried !== undefined) {
    const throttled = awsCode === "ThrottlingException";
    return { ...base, code: retried, retry: true, throttled };
  }
  if (status >= 500) {
    return { ...base, code: "kms_unavailable", retry: true, throttled: false };
  }
  const final = Object.hasOwn(FINAL, awsCode) ? FINAL[awsCode] : undefined;
  if (final !== undefined) {
    return { ...base, code: final, retry: false, throttled: false };
  }
  const bare429 = status === 429 && awsCode === "";
  return {
    ...base,
    code: "kms_unavailable",
    retry: bare429,
    throttled: bare429,
  };
}
