import { ConvexError } from "convex/values";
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

/** The `ConvexError` the component throws for `e`, which crosses the boundary intact. */
export function toConvexError(e: SecretsError): ConvexError<SecretsErrorData> {
  const data: SecretsErrorData = { code: e.code, message: e.message };
  if (e.keyring !== undefined) data.keyring = e.keyring;
  if (e.tenant !== undefined) data.tenant = e.tenant;
  if (e.group !== undefined) data.group = e.group;
  if (e.secretName !== undefined) data.name = e.secretName;
  if (e.causes !== undefined) data.causes = [...e.causes];
  const c = new ConvexError(data);
  c.message = e.message;
  return c;
}

const CODES: ReadonlySet<string> = new Set(ERROR_CODES);

function asData(data: unknown): SecretsErrorData | null {
  let d = data;
  if (typeof d === "string") {
    try {
      d = JSON.parse(d);
    } catch {
      return null;
    }
  }
  if (typeof d !== "object" || d === null || Array.isArray(d)) return null;
  const r = d as Record<string, unknown>;
  if (typeof r.code !== "string" || !CODES.has(r.code)) return null;
  if (typeof r.message !== "string") return null;
  for (const k of ["keyring", "tenant", "group", "name"] as const) {
    if (r[k] !== undefined && typeof r[k] !== "string") return null;
  }
  if (
    r.causes !== undefined &&
    !(Array.isArray(r.causes) && r.causes.every((c) => typeof c === "string"))
  ) {
    return null;
  }
  return r as SecretsErrorData;
}

/**
 * The `SecretsError` a caught error carries: a `ConvexError` (or anything
 * with a `data` field, as one from another copy of `convex` arrives) whose
 * data is `SecretsErrorData`, as an object or the JSON string a function
 * boundary may leave. Anything else is returned unchanged.
 */
export function fromConvexError(e: unknown): unknown {
  if (e instanceof SecretsError) return e;
  if (typeof e !== "object" || e === null || !("data" in e)) return e;
  const data = asData((e as { data: unknown }).data);
  if (data === null) return e;
  const fields: SecretsErrorFields = {};
  if (data.keyring !== undefined) fields.keyring = data.keyring;
  if (data.tenant !== undefined) fields.tenant = data.tenant;
  if (data.group !== undefined) fields.group = data.group;
  if (data.name !== undefined) fields.secretName = data.name;
  if (data.causes !== undefined) fields.causes = data.causes;
  return new SecretsError(data.code, data.message, fields);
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
