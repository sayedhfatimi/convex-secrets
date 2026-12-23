import type { FunctionReference } from "convex/server";

/**
 * The public contract: what the app declares, passes and gets back.
 * Convex validators mirroring these are in `validators.ts`; the name rules
 * are in `names.ts`.
 */

export type { ErrorCode, SecretsErrorData } from "./errors.js";

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/** `/^[a-z][a-z0-9-]{0,31}$/`. */
export type KeyringName = string;
/** 1–128 printable characters, no control characters; absent = single-tenant. */
export type Tenant = string;
/** 1–128 printable characters, no control characters; app-chosen, e.g. `"user:abc"`. */
export type GroupName = string;
/** 1–128 printable characters, no control characters. */
export type SecretName = string;

/** What holds a keyring's key-encryption key. */
export type KeyringKind = "env" | "aws-kms";

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/** Why the component is asking for AWS credentials. */
export type Purpose =
  | "generate"
  | "unwrap"
  | "wrap"
  | "rewrap"
  | "release"
  | "check";

/**
 * What the app's credentials callback returns for one KMS call. `keyArn`,
 * when given, is the tenant's own key for new wraps (never for unwrapping,
 * which uses the ARN stored with the group).
 */
export type Credentials = {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  keyArn?: string;
};

/** What the app's credentials callback receives (`credentialsArgs` validates it). */
export type CredentialsArgs = {
  keyring: KeyringName;
  tenant?: Tenant;
  purpose: Purpose;
  keyArn: string;
};

/**
 * The app's credentials callback. A function handle carries no kind at
 * runtime, so the app says which it gave: exactly one of `query` or `action`.
 */
export type CredentialsHandle =
  | {
      query: FunctionReference<
        "query",
        "internal",
        CredentialsArgs,
        Credentials | null
      >;
      action?: never;
    }
  | {
      action: FunctionReference<
        "action",
        "internal",
        CredentialsArgs,
        Credentials | null
      >;
      query?: never;
    };

// ---------------------------------------------------------------------------
// Declarations
// ---------------------------------------------------------------------------

/** One keyring as the app declares it. */
export type KeyringDecl =
  | { kek: "env"; releasable?: boolean }
  | {
      kek: "aws-kms";
      /**
       * A key ARN, `arn:aws:kms:<region>:<12 digits>:key/<id or mrk-id>`, in
       * the `aws` partition. Alias ARNs and bare ids are refused.
       */
      keyId: string;
      credentials: CredentialsHandle;
      /**
       * Fixed entries added to every encryption context. Keys are printable
       * ASCII not starting with `$`, `_` or `cs:` (they are stored as Convex
       * field names, and `cs:` is the component's own); at most 8 entries,
       * each key and value at most 128 characters.
       */
      context?: Record<string, string>;
      releasable?: boolean;
    };

export type SecretsOptions = {
  keyrings: Record<KeyringName, KeyringDecl>;
  /** Per KMS keyring, a local endpoint to send KMS calls to instead of AWS (tests only). */
  testEndpoints?: Record<KeyringName, string>;
};

/** A function handle as the component stores it (from `createFunctionHandle`). */
export type HandleRef = { kind: "query" | "action"; handle: string };

/** A keyring as the component records it: `KeyringDecl` with the handle as a string. */
export type KeyringConfig =
  | { kek: "env"; releasable?: boolean }
  | {
      kek: "aws-kms";
      keyId: string;
      credentials: HandleRef;
      context?: Record<string, string>;
      releasable?: boolean;
    };

/** `SecretsOptions` as the client builds it for the component, recorded by hash. */
export type SecretsConfig = {
  keyrings: Record<KeyringName, KeyringConfig>;
  testEndpoints?: Record<KeyringName, string>;
};

/** What wraps a group's DEK: an env KEK version, or the KMS key ARN that wrapped it. */
export type KekRef =
  | { kind: "env"; version: number }
  | { kind: "aws-kms"; keyArn: string };

// ---------------------------------------------------------------------------
// Calls and results
// ---------------------------------------------------------------------------

/** How a secret's hint is made: `text` is at most 64 characters. Default `"none"`. */
export type HintSpec = "none" | "last4" | "first8" | { text: string };
export type SecretRef = { tenant?: Tenant; group: GroupName; name: SecretName };
export type GroupRef = { tenant?: Tenant; group: GroupName };

export type GetResult =
  | { ok: true; value: string; updatedAt: number }
  | { ok: false; reason: "not_found" };

export type ListedSecret = {
  name: SecretName;
  hint?: string;
  createdAt: number;
  updatedAt: number;
};

/** A group's ciphertexts, for a worker holding its released DEK. Never plaintext. */
export type SealedGroup = {
  tenant?: Tenant;
  group: GroupName;
  formatVersion: 1;
  dekVersion: number;
  secrets: { name: SecretName; ciphertext: string; updatedAt: number }[];
};

export type ReleasedKey = {
  /** Base64, 32 bytes. */
  dek: string;
  dekVersion: number;
  formatVersion: 1;
};

export type SecretsEventKind =
  | "put"
  | "delete"
  | "group_created"
  | "group_deleted"
  | "kek_rotated"
  | "dek_rotated"
  | "group_moved"
  | "key_released"
  | "check";

export type SecretsEvent = {
  at: number;
  kind: SecretsEventKind;
  tenant?: string;
  group?: string;
  name?: string;
  keyring?: string;
  purpose?: string;
};

export type EventsPage = {
  page: SecretsEvent[];
  cursor: string;
  isDone: boolean;
};

/** A group a job could not reach, and why (identifiers only). */
export type UnavailableGroup = {
  tenant?: string;
  group: string;
  reason: string;
};

export type JobStatus = {
  id: string;
  kind: "rotateKek";
  keyring: string;
  done: number;
  /** The first `MAX_UNAVAILABLE_LISTED`. */
  unavailable: UnavailableGroup[];
  unavailableCount: number;
  error?: string;
  finished: boolean;
  startedAt: number;
  finishedAt?: number;
};

export type CheckStep = { step: string; ok: boolean; detail?: string };

export type CheckReport = {
  keyring: string;
  kind: KeyringKind;
  ok: boolean;
  latencyMs?: number;
  steps: CheckStep[];
  versions?: number[];
  groupsNeedingMissingVersions?: number;
  causes?: string[];
}[];

// ---------------------------------------------------------------------------
// Caps
// ---------------------------------------------------------------------------

/** The largest value, in UTF-8 bytes (32 KiB). */
export const MAX_VALUE_BYTES = 32 * 1024;
/** The most secrets in a group, so `rotateGroup` re-encrypts a group in one mutation. */
export const MAX_SECRETS_PER_GROUP = 100;
/** The longest `{ text }` hint, in characters. */
export const MAX_HINT_CHARS = 64;
/** The most groups a KEK rotation page re-wraps. */
export const ROTATION_PAGE = 100;
/** The most unavailable groups a job lists (`unavailableCount` counts them all). */
export const MAX_UNAVAILABLE_LISTED = 50;
/** The most rows one mutation writes, and the most events one `pruneEvents` call deletes. */
export const MAX_BATCH = 500;
/** The longest tenant, group or secret name, in characters. */
export const MAX_NAME_CHARS = 128;
/** The most fixed `context` entries a KMS keyring declares. */
export const MAX_CONTEXT_ENTRIES = 8;
/** The longest fixed `context` key or value, in characters. */
export const MAX_CONTEXT_CHARS = 128;
/** The prefix of the component's own encryption-context keys. */
export const CONTEXT_PREFIX = "cs:";
