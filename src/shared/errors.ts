import { MAX_HINT_CHARS, MAX_VALUE_BYTES } from "./types.js";

/** Every code a `SecretsError` carries. */
export const ERROR_CODES = [
  "invalid_argument",
  "not_found",
  "key_unavailable",
  "access_denied",
  "kms_unavailable",
  "integrity",
  "wrong_context",
  "release_refused",
  "credentials_failed",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

/**
 * What an error may name besides its code and message: identifiers only,
 * never a value, a key or a credential.
 */
export type SecretsErrorFields = {
  keyring?: string;
  tenant?: string;
  group?: string;
  /** The secret's name (`name` in `SecretsErrorData`). */
  secretName?: string;
  /** Ranked likely fixes, most likely first (`access_denied` only). */
  causes?: string[];
};

/** A `SecretsError` as the component throws it: `ConvexError` data. */
export type SecretsErrorData = {
  code: ErrorCode;
  message: string;
  keyring?: string;
  tenant?: string;
  group?: string;
  name?: string;
  causes?: string[];
};

/** The one error type of this package; `code` says which. */
export class SecretsError extends Error {
  override readonly name = "SecretsError";
  readonly code: ErrorCode;
  // `declare`: no own property unless given (a class field would define it).
  declare readonly keyring?: string;
  declare readonly tenant?: string;
  declare readonly group?: string;
  declare readonly secretName?: string;
  declare readonly causes?: string[];

  constructor(
    code: ErrorCode,
    message: string,
    fields: SecretsErrorFields = {},
  ) {
    super(message);
    this.code = code;
    // Only the fields given, so a round trip through ConvexError data
    // (which has no undefined fields) gives back an equal object.
    if (fields.keyring !== undefined) this.keyring = fields.keyring;
    if (fields.tenant !== undefined) this.tenant = fields.tenant;
    if (fields.group !== undefined) this.group = fields.group;
    if (fields.secretName !== undefined) this.secretName = fields.secretName;
    if (fields.causes !== undefined) this.causes = [...fields.causes];
  }
}

// ---------------------------------------------------------------------------
// Constructors for failures about a value. They take sizes, never the value.
// ---------------------------------------------------------------------------

/** Where a secret lives, as errors name it. */
export type ErrorRef = { tenant?: string; group: string; name: string };

const refFields = (ref: ErrorRef, keyring?: string): SecretsErrorFields => {
  const f: SecretsErrorFields = { group: ref.group, secretName: ref.name };
  if (ref.tenant !== undefined) f.tenant = ref.tenant;
  if (keyring !== undefined) f.keyring = keyring;
  return f;
};

const where = (ref: ErrorRef) =>
  `secret "${ref.name}" in group "${ref.group}"${
    ref.tenant === undefined ? "" : ` of tenant "${ref.tenant}"`
  }`;

/** A value over `MAX_VALUE_BYTES` (UTF-8). */
export function valueTooLarge(ref: ErrorRef, bytes: number): SecretsError {
  return new SecretsError(
    "invalid_argument",
    `the value of ${where(ref)} is ${bytes} bytes; the limit is ${MAX_VALUE_BYTES}`,
    refFields(ref),
  );
}

/** A `{ text }` hint over `MAX_HINT_CHARS`. */
export function hintTooLong(ref: ErrorRef, chars: number): SecretsError {
  return new SecretsError(
    "invalid_argument",
    `the hint of ${where(ref)} is ${chars} characters; the limit is ${MAX_HINT_CHARS}`,
    refFields(ref),
  );
}

/** A ciphertext that failed to open: tampered, or copied from another row. */
export function integrityFailed(ref: ErrorRef, keyring?: string): SecretsError {
  return new SecretsError(
    "integrity",
    `${where(ref)} failed to decrypt: its ciphertext was changed or belongs to another row`,
    refFields(ref, keyring),
  );
}

/** Whose data key failed to unwrap: identifiers only. */
export type DekErrorRef = { tenant?: string; group: string; keyring: string };

/** A wrapped DEK that failed to unwrap: tampered, or copied from another group, keyring or KEK version. */
export function wrappedDekIntegrityFailed(b: DekErrorRef): SecretsError {
  const f: SecretsErrorFields = { group: b.group, keyring: b.keyring };
  if (b.tenant !== undefined) f.tenant = b.tenant;
  return new SecretsError(
    "integrity",
    `the data key of group "${b.group}"${
      b.tenant === undefined ? "" : ` of tenant "${b.tenant}"`
    } failed to unwrap under keyring "${b.keyring}": it was changed or belongs to another group, keyring or key version`,
    f,
  );
}
