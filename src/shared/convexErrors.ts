import { ConvexError } from "convex/values";
import {
  ERROR_CODES,
  SecretsError,
  type SecretsErrorData,
  type SecretsErrorFields,
} from "./errors.js";

/**
 * `SecretsError` across a Convex function boundary. Kept apart from
 * `errors.ts` so the `./envelope` entry, which uses `SecretsError`, reaches
 * no `convex` module.
 */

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
