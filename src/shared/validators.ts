import { v } from "convex/values";
import type { CredentialsArgs, Purpose } from "./types.js";

/** Convex validators mirroring `types.ts`. */

export const vPurpose = v.union(
  v.literal("generate"),
  v.literal("unwrap"),
  v.literal("wrap"),
  v.literal("rewrap"),
  v.literal("release"),
  v.literal("check"),
);

export const vKeyringKind = v.union(v.literal("env"), v.literal("aws-kms"));

// ---------------------------------------------------------------------------
// The app's credentials callback
// ---------------------------------------------------------------------------

/**
 * Args of the app's credentials callback:
 * `internalQuery({ args: credentialsArgs, … })` (or an action).
 */
export const credentialsArgs = {
  keyring: v.string(),
  tenant: v.optional(v.string()),
  purpose: vPurpose,
  keyArn: v.string(),
};

/**
 * The args the component calls the credentials callback with, as
 * `credentialsArgs` validates them: `key` is the KMS key ARN the call is
 * about; `tenant` only when the group has one.
 */
export function credentialsCallArgs(
  keyring: string,
  purpose: Purpose,
  key: string,
  tenant?: string,
): CredentialsArgs {
  return {
    keyring,
    purpose,
    keyArn: key,
    ...(tenant === undefined ? {} : { tenant }),
  };
}

/** What the credentials callback returns. */
export const vCredentials = v.union(
  v.object({
    accessKeyId: v.string(),
    secretAccessKey: v.string(),
    sessionToken: v.optional(v.string()),
    keyArn: v.optional(v.string()),
  }),
  v.null(),
);

// ---------------------------------------------------------------------------
// The recorded config
// ---------------------------------------------------------------------------

export const vHandleRef = v.object({
  kind: v.union(v.literal("query"), v.literal("action")),
  handle: v.string(),
});

/** `KeyringConfig`: a keyring as the component records it, its handle as a string. */
export const vKeyringConfig = v.union(
  v.object({ kek: v.literal("env"), releasable: v.optional(v.boolean()) }),
  v.object({
    kek: v.literal("aws-kms"),
    keyId: v.string(),
    credentials: vHandleRef,
    // Keys are valid Convex field names: `names.ts` checks them first.
    context: v.optional(v.record(v.string(), v.string())),
    releasable: v.optional(v.boolean()),
  }),
);

/** `SecretsConfig`: the app's options as the component records them. */
export const vSecretsConfig = v.object({
  keyrings: v.record(v.string(), vKeyringConfig),
  testEndpoints: v.optional(v.record(v.string(), v.string())),
});

/** `KekRef`: what wraps a group's DEK. */
export const vKekRef = v.union(
  v.object({ kind: v.literal("env"), version: v.number() }),
  v.object({ kind: v.literal("aws-kms"), keyArn: v.string() }),
);

// ---------------------------------------------------------------------------
// Calls and results
// ---------------------------------------------------------------------------

export const vHintSpec = v.union(
  v.literal("none"),
  v.literal("last4"),
  v.literal("first8"),
  v.object({ text: v.string() }),
);

export const vGetResult = v.union(
  v.object({ ok: v.literal(true), value: v.string(), updatedAt: v.number() }),
  v.object({ ok: v.literal(false), reason: v.literal("not_found") }),
);

export const vListedSecret = v.object({
  name: v.string(),
  hint: v.optional(v.string()),
  createdAt: v.number(),
  updatedAt: v.number(),
});

export const vSealedGroup = v.object({
  tenant: v.optional(v.string()),
  group: v.string(),
  formatVersion: v.literal(1),
  dekVersion: v.number(),
  secrets: v.array(
    v.object({
      name: v.string(),
      ciphertext: v.string(),
      updatedAt: v.number(),
    }),
  ),
});

export const vReleasedKey = v.object({
  dek: v.string(),
  dekVersion: v.number(),
  formatVersion: v.literal(1),
});

export const vEventKind = v.union(
  v.literal("put"),
  v.literal("delete"),
  v.literal("group_created"),
  v.literal("group_deleted"),
  v.literal("kek_rotated"),
  v.literal("dek_rotated"),
  v.literal("group_moved"),
  v.literal("key_released"),
  v.literal("check"),
);

/** An event's fields, as the `events` table stores them. */
export const eventFields = {
  at: v.number(),
  kind: vEventKind,
  tenant: v.optional(v.string()),
  group: v.optional(v.string()),
  name: v.optional(v.string()),
  keyring: v.optional(v.string()),
  purpose: v.optional(v.string()),
};

export const vSecretsEvent = v.object(eventFields);

export const vEventsPage = v.object({
  page: v.array(vSecretsEvent),
  cursor: v.string(),
  isDone: v.boolean(),
});

export const vUnavailableGroup = v.object({
  tenant: v.optional(v.string()),
  group: v.string(),
  reason: v.string(),
});

export const vJobStatus = v.object({
  id: v.string(),
  kind: v.literal("rotateKek"),
  keyring: v.string(),
  done: v.number(),
  unavailable: v.array(vUnavailableGroup),
  unavailableCount: v.number(),
  error: v.optional(v.string()),
  finished: v.boolean(),
  startedAt: v.number(),
  finishedAt: v.optional(v.number()),
});

export const vCheckStep = v.object({
  step: v.string(),
  ok: v.boolean(),
  detail: v.optional(v.string()),
});

export const vCheckReport = v.array(
  v.object({
    keyring: v.string(),
    kind: vKeyringKind,
    ok: v.boolean(),
    latencyMs: v.optional(v.number()),
    steps: v.array(vCheckStep),
    versions: v.optional(v.array(v.number())),
    groupsNeedingMissingVersions: v.optional(v.number()),
    causes: v.optional(v.array(v.string())),
  }),
);
