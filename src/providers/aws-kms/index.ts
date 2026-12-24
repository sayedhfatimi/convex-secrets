import { constantTimeEqual, fromBase64, toBase64 } from "../../crypto/bytes.js";
import {
  SecretsError,
  type SecretsErrorFields,
  wrappedDekIntegrityFailed,
} from "../../shared/errors.js";
import { parseKeyArn } from "../../shared/names.js";
import {
  CONTEXT_PREFIX,
  type KekBinding,
  type KeyringConfig,
  type Purpose,
} from "../../shared/types.js";
import { CheckSteps, sealAndOpen } from "../check.js";
import {
  CHECK_GROUP,
  type KekProvider,
  type ProviderContext,
  type WrappedDek,
} from "../types.js";
import { kmsCall, kmsCodeOf } from "./api.js";
import type { AwsKeys, KmsOp } from "./sign.js";

/**
 * The AWS KMS KEK holder: a group's DEK comes from `GenerateDataKey` under the
 * keyring's key (or the tenant's, from the credentials), is stored wrapped
 * with the key ARN KMS answered with, and is unwrapped by `Decrypt` pinned to
 * that stored ARN, so repointing an alias or changing `keyId` never breaks an
 * existing group. Every call is a signed `fetch`, so it runs in actions only.
 */

/** The DEK's length in bytes (`KeySpec: "AES_256"`). */
const DEK_BYTES = 32;

/**
 * A group's KMS encryption context: the keyring's fixed entries (which can't
 * use the prefix), then the component's own entries (`cs:` keys), last so
 * that a recorded config which bypassed the client can't overwrite them. The
 * same context wraps, unwraps and re-encrypts.
 */
export function encryptionContext(
  b: KekBinding,
  decl: KeyringConfig,
): Record<string, string> {
  const fixed = decl.kek === "aws-kms" ? decl.context : undefined;
  return {
    ...fixed,
    [`${CONTEXT_PREFIX}keyring`]: b.keyring,
    [`${CONTEXT_PREFIX}group`]: b.group,
    ...(b.tenant ? { [`${CONTEXT_PREFIX}tenant`]: b.tenant } : {}),
  };
}

export type KmsProviderOptions = {
  /** Replaces `pc.fetch` for every call (the fake KMS's `fetch`). */
  fetch?: typeof fetch;
  /** The retry jitter source, in [0, 1); default `Math.random`. */
  random?: () => number;
};

const fieldsOf = (b: KekBinding): SecretsErrorFields => ({
  keyring: b.keyring,
  group: b.group,
  ...(b.tenant === undefined ? {} : { tenant: b.tenant }),
});

/** The keyring's KMS declaration; anything else is a wiring mistake. */
function kmsDecl(pc: ProviderContext, b: KekBinding) {
  const decl = pc.decl;
  if (decl.kek !== "aws-kms") {
    throw new SecretsError(
      "invalid_argument",
      `keyring "${b.keyring}" is not a KMS keyring`,
      fieldsOf(b),
    );
  }
  return decl;
}

type Creds = AwsKeys & { keyArn?: string };

/**
 * A credential with a control character in it, or whitespace before or
 * after it (a pasted newline, a stray space): it would fail signing with an
 * error that quotes it, or at AWS as a signature mismatch that names
 * nothing.
 */
const SPOILED = /\p{Cc}|^\s|\s$/u;

/**
 * The app's credentials for one call about `key`. The callback's own error
 * text is never passed on (it may quote a secret), and a refused credential
 * is never named or quoted.
 */
async function askCredentials(
  pc: ProviderContext,
  b: KekBinding,
  purpose: Purpose,
  key: string,
): Promise<Creds> {
  const fields = fieldsOf(b);
  if (pc.credentials === undefined) {
    throw new SecretsError(
      "credentials_failed",
      `keyring "${b.keyring}" has no credentials callback`,
      fields,
    );
  }
  let c: Creds;
  try {
    c = await pc.credentials(purpose, key, b.tenant);
  } catch (e) {
    if (e instanceof SecretsError) throw e;
    throw new SecretsError(
      "credentials_failed",
      `the credentials callback of keyring "${b.keyring}" failed`,
      fields,
    );
  }
  const ok = (s: unknown) => typeof s === "string" && s !== "";
  if (
    typeof c !== "object" ||
    c === null ||
    !ok(c.accessKeyId) ||
    !ok(c.secretAccessKey) ||
    (c.sessionToken !== undefined && typeof c.sessionToken !== "string")
  ) {
    throw new SecretsError(
      "credentials_failed",
      `the credentials callback of keyring "${b.keyring}" returned no AWS access key id and secret`,
      fields,
    );
  }
  if (
    SPOILED.test(c.accessKeyId) ||
    SPOILED.test(c.secretAccessKey) ||
    (c.sessionToken !== undefined && SPOILED.test(c.sessionToken))
  ) {
    throw new SecretsError(
      "credentials_failed",
      `the credentials callback of keyring "${b.keyring}" returned an AWS access key id, secret or session token holding a control character or starting or ending with whitespace`,
      fields,
    );
  }
  return c;
}

/** A reply field that must be standard base64. */
function blobOf(
  reply: unknown,
  field: string,
  op: KmsOp,
  b: KekBinding,
): string {
  const v = (reply as Record<string, unknown> | null)?.[field];
  if (typeof v === "string") {
    try {
      fromBase64(v);
      return v;
    } catch {
      // Falls through to the malformed-reply error.
    }
  }
  throw malformed(op, field, b);
}

/** The reply's `KeyId`, which must be a key ARN. */
function keyArnOf(reply: unknown, op: KmsOp, b: KekBinding): string {
  const v = (reply as Record<string, unknown> | null)?.KeyId;
  try {
    parseKeyArn(v);
    return v as string;
  } catch {
    throw malformed(op, "KeyId", b);
  }
}

function malformed(op: KmsOp, field: string, b: KekBinding): SecretsError {
  return new SecretsError(
    "kms_unavailable",
    `KMS ${op} for keyring "${b.keyring}" replied without a valid ${field}`,
    fieldsOf(b),
  );
}

/**
 * A reply's `Plaintext`: the DEK, which must be 32 bytes. Anything else is a
 * malformed reply from GenerateDataKey (KMS asked for AES_256 answered with
 * something else), and an integrity failure from Decrypt (the blob wrapped
 * something that isn't our DEK).
 */
function dekOf(reply: unknown, op: KmsOp, b: KekBinding): Uint8Array {
  const dek = fromBase64(blobOf(reply, "Plaintext", op, b));
  if (dek.length !== DEK_BYTES) {
    throw op === "GenerateDataKey"
      ? malformed(op, "Plaintext", b)
      : wrappedDekIntegrityFailed(b);
  }
  return dek;
}

/** A stored wrapping's key ARN; anything not a KMS key ARN was never ours. */
function storedArn(w: WrappedDek, b: KekBinding): string {
  if (w.kek.kind !== "aws-kms") throw wrappedDekIntegrityFailed(b);
  try {
    parseKeyArn(w.kek.keyArn);
  } catch {
    throw wrappedDekIntegrityFailed(b);
  }
  return w.kek.keyArn;
}

/** KMS's integrity refusals read as the env provider's: the wrapped DEK. */
function asIntegrity(e: unknown, b: KekBinding): never {
  if (e instanceof SecretsError && e.code === "integrity") {
    throw wrappedDekIntegrityFailed(b);
  }
  throw e;
}

/** A data key handed to `wrap` must be 32 bytes. */
function checkDek(dek: Uint8Array, b: KekBinding): void {
  if (dek.length !== DEK_BYTES) {
    throw new SecretsError(
      "invalid_argument",
      `a data key is ${DEK_BYTES} bytes`,
      fieldsOf(b),
    );
  }
}

/** Whether two key ARNs share a region and account (so ReEncrypt can move between them). */
function sameHome(a: string, b: string): boolean {
  const x = parseKeyArn(a);
  const y = parseKeyArn(b);
  return x.region === y.region && x.account === y.account;
}

/** The KMS provider; `opts` are for tests and the fake KMS. */
export function createKmsProvider(opts: KmsProviderOptions = {}): KekProvider {
  const call = (
    pc: ProviderContext,
    b: KekBinding,
    creds: AwsKeys,
    keyArn: string,
    op: KmsOp,
    body: unknown,
    secrets?: string[],
  ) =>
    kmsCall(pc, creds, parseKeyArn(keyArn).region, op, body, {
      fields: fieldsOf(b),
      ...(opts.fetch === undefined ? {} : { fetch: opts.fetch }),
      ...(opts.random === undefined ? {} : { random: opts.random }),
      ...(secrets === undefined ? {} : { secrets }),
    });

  /** Wraps `dek` under `target` with KMS Encrypt. */
  async function encrypt(
    pc: ProviderContext,
    b: KekBinding,
    creds: AwsKeys,
    target: string,
    dek: Uint8Array,
  ): Promise<WrappedDek> {
    const decl = kmsDecl(pc, b);
    const plaintext = toBase64(dek);
    const reply = await call(
      pc,
      b,
      creds,
      target,
      "Encrypt",
      {
        KeyId: target,
        Plaintext: plaintext,
        EncryptionContext: encryptionContext(b, decl),
      },
      [plaintext],
    );
    return {
      wrappedDek: blobOf(reply, "CiphertextBlob", "Encrypt", b),
      kek: { kind: "aws-kms", keyArn: keyArnOf(reply, "Encrypt", b) },
    };
  }

  /** The DEK, by Decrypt pinned to the stored ARN. */
  async function decrypt(
    pc: ProviderContext,
    b: KekBinding,
    w: WrappedDek,
  ): Promise<Uint8Array> {
    const decl = kmsDecl(pc, b);
    const arn = storedArn(w, b);
    // Always the stored ARN: a `keyArn` from the credentials is for new
    // wraps only.
    const creds = await askCredentials(pc, b, "unwrap", arn);
    const reply = await call(pc, b, creds, arn, "Decrypt", {
      CiphertextBlob: w.wrappedDek,
      EncryptionContext: encryptionContext(b, decl),
      KeyId: arn,
    }).catch((e: unknown) => asIntegrity(e, b));
    return dekOf(reply, "Decrypt", b);
  }

  /** Moves `w` from `source` to `dest` (one region and account) by ReEncrypt. */
  async function reEncrypt(
    pc: ProviderContext,
    b: KekBinding,
    creds: AwsKeys,
    w: WrappedDek,
    source: string,
    dest: string,
  ): Promise<WrappedDek> {
    const context = encryptionContext(b, kmsDecl(pc, b));
    const reply = await call(pc, b, creds, source, "ReEncrypt", {
      CiphertextBlob: w.wrappedDek,
      SourceKeyId: source,
      SourceEncryptionContext: context,
      DestinationKeyId: dest,
      DestinationEncryptionContext: context,
    }).catch((e: unknown) => asIntegrity(e, b));
    return {
      wrappedDek: blobOf(reply, "CiphertextBlob", "ReEncrypt", b),
      kek: { kind: "aws-kms", keyArn: keyArnOf(reply, "ReEncrypt", b) },
    };
  }

  return {
    inTransaction: false,

    async generate(pc, b) {
      const decl = kmsDecl(pc, b);
      const creds = await askCredentials(pc, b, "generate", decl.keyId);
      const target = creds.keyArn ?? decl.keyId;
      const reply = await call(pc, b, creds, target, "GenerateDataKey", {
        KeyId: target,
        KeySpec: "AES_256",
        EncryptionContext: encryptionContext(b, decl),
      });
      return {
        dek: dekOf(reply, "GenerateDataKey", b),
        wrappedDek: blobOf(reply, "CiphertextBlob", "GenerateDataKey", b),
        kek: {
          kind: "aws-kms",
          keyArn: keyArnOf(reply, "GenerateDataKey", b),
        },
      };
    },

    async wrap(pc, b, dek) {
      const decl = kmsDecl(pc, b);
      checkDek(dek, b);
      const creds = await askCredentials(pc, b, "wrap", decl.keyId);
      return await encrypt(pc, b, creds, creds.keyArn ?? decl.keyId, dek);
    },

    unwrap: decrypt,

    async rewrap(pc, b, w, targetKeyArn) {
      kmsDecl(pc, b);
      const source = storedArn(w, b);
      // The destination is decided by the credentials (a tenant's own key)
      // before the region and account are compared; still before any KMS call.
      const creds = await askCredentials(pc, b, "rewrap", targetKeyArn);
      const dest = creds.keyArn ?? targetKeyArn;
      if (!sameHome(source, dest)) {
        throw new SecretsError(
          "invalid_argument",
          `ReEncrypt needs the source and destination keys in one region and account; re-wrap group "${b.group}" by unwrapping and wrapping instead`,
          fieldsOf(b),
        );
      }
      return await reEncrypt(pc, b, creds, w, source, dest);
    },

    /**
     * KEK rotation: the target is the key the credentials name for the
     * tenant with purpose `rewrap`, else the keyring's `keyId`. A group
     * already under it is left alone; one whose key shares the target's
     * region and account is moved by ReEncrypt (the DEK never leaves KMS);
     * any other by Decrypt under its stored key and Encrypt of the same DEK
     * under the target, each with its own credentials.
     */
    async rekey(pc, b, w) {
      const decl = kmsDecl(pc, b);
      const source = storedArn(w, b);
      const creds = await askCredentials(pc, b, "rewrap", decl.keyId);
      const target = creds.keyArn ?? decl.keyId;
      if (target === source) return null;
      if (sameHome(source, target)) {
        return await reEncrypt(pc, b, creds, w, source, target);
      }
      const dek = await decrypt(pc, b, w);
      try {
        const wrapCreds = await askCredentials(pc, b, "wrap", target);
        // The target was chosen above: a key the wrap answer names is not
        // asked for twice.
        return await encrypt(pc, b, wrapCreds, target, dek);
      } finally {
        dek.fill(0);
      }
    },

    /**
     * The keyring's readiness: the credentials (purpose `check`, asked about
     * the declared `keyId`), DescribeKey on that key (state, usage and spec;
     * refused, a note, since the round trip proves them), then a round trip
     * for the probe group under the keyring's context: GenerateDataKey,
     * Decrypt pinned to the ARN it answered with, a probe sealed and opened.
     * Nothing is stored. It stops at the first failed step; a refusal's
     * ranked `causes` come with it. `latencyMs` is the KMS round trip.
     * Per-tenant keys from the credentials are not probed.
     */
    async check(pc) {
      const steps = new CheckSteps();
      const b: KekBinding = { group: CHECK_GROUP, keyring: pc.keyring };
      let causes: string[] | undefined;
      let latencyMs: number | undefined;
      const report = () => ({
        keyring: pc.keyring,
        kind: "aws-kms" as const,
        ok: steps.ok,
        ...(latencyMs === undefined ? {} : { latencyMs }),
        steps: steps.steps,
        ...(causes === undefined ? {} : { causes }),
      });
      /**
       * A failed step ends the check. When it found the key `tried`
       * unavailable, the report remembers that key, so `missing` counts the
       * groups on it.
       */
      const failed = (step: string, e: unknown, tried?: string) => {
        steps.fail(step, e);
        if (e instanceof SecretsError && e.causes !== undefined) {
          causes = [...e.causes];
        }
        const r = report();
        if (
          tried !== undefined &&
          e instanceof SecretsError &&
          e.code === "key_unavailable"
        ) {
          unavailableKeys.set(r, tried);
        }
        return r;
      };

      let decl: ReturnType<typeof kmsDecl>;
      let creds: Creds;
      try {
        decl = kmsDecl(pc, b);
        creds = await askCredentials(pc, b, "check", decl.keyId);
      } catch (e) {
        return failed("credentials", e);
      }
      steps.hide(creds.accessKeyId);
      steps.hide(creds.secretAccessKey);
      steps.hide(creds.sessionToken);
      const keyId = decl.keyId;
      steps.pass(
        "credentials",
        `returned for key ${keyId}; per-tenant keys are not probed`,
      );

      try {
        const reply = await call(pc, b, creds, keyId, "DescribeKey", {
          KeyId: keyId,
        });
        steps.pass("describe key", describeKeyDetail(reply, keyId, b));
      } catch (e) {
        if (kmsCodeOf(e) !== "AccessDeniedException") {
          return failed("describe key", e, keyId);
        }
        steps.pass("describe key", DESCRIBE_DENIED);
      }

      let dek: Uint8Array | undefined;
      let back: Uint8Array | undefined;
      try {
        const context = encryptionContext(b, decl);
        const started = pc.now();
        let wrapped: WrappedDek;
        try {
          const reply = await call(pc, b, creds, keyId, "GenerateDataKey", {
            KeyId: keyId,
            KeySpec: "AES_256",
            EncryptionContext: context,
          });
          dek = dekOf(reply, "GenerateDataKey", b);
          steps.hide(dek);
          wrapped = {
            wrappedDek: blobOf(reply, "CiphertextBlob", "GenerateDataKey", b),
            kek: {
              kind: "aws-kms",
              keyArn: keyArnOf(reply, "GenerateDataKey", b),
            },
          };
        } catch (e) {
          return failed("generate data key", e, keyId);
        }
        const arn = storedArn(wrapped, b);
        steps.pass("generate data key", `under ${arn}`);

        try {
          const reply = await call(pc, b, creds, arn, "Decrypt", {
            CiphertextBlob: wrapped.wrappedDek,
            EncryptionContext: context,
            KeyId: arn,
          }).catch((e: unknown) => asIntegrity(e, b));
          back = dekOf(reply, "Decrypt", b);
          if (!constantTimeEqual(back, dek)) throw wrappedDekIntegrityFailed(b);
        } catch (e) {
          return failed("decrypt (pinned)", e, arn);
        }
        latencyMs = Math.max(0, pc.now() - started);
        steps.pass("decrypt (pinned)", `pinned to ${arn}`);

        try {
          await sealAndOpen(dek, pc.keyring, steps);
        } catch (e) {
          return failed("seal and open", e);
        }
        steps.pass("seal and open");
        return report();
      } finally {
        dek?.fill(0);
        back?.fill(0);
      }
    },

    /**
     * When the check found the declared key (or the key the probe was
     * pinned to) unavailable: the groups whose stored key ARN is that key.
     * Groups pinned to older keys of the keyring, or to per-tenant keys,
     * are not probed, so they aren't counted. Null otherwise.
     */
    missing(report) {
      const arn = unavailableKeys.get(report);
      if (arn === undefined) return null;
      return (kek) => kek.kind === "aws-kms" && kek.keyArn === arn;
    },
  };
}

/** The describe-key note when DescribeKey is refused: not a failure. */
const DESCRIBE_DENIED =
  "DescribeKey not allowed; usage and spec inferred from the round trip";

/**
 * The key each failed check report found unavailable (disabled, pending
 * deletion, gone or unusable), by the report object `check` returned:
 * `missing` reads it to count the groups on that key.
 */
const unavailableKeys = new WeakMap<object, string>();

/**
 * The key states a key is usable in: `Enabled`, and `Updating`, which KMS
 * gives a multi-Region key while its primary Region changes (it stays
 * usable for cryptographic operations meanwhile).
 */
const USABLE_STATES: ReadonlySet<string> = new Set(["Enabled", "Updating"]);

/**
 * DescribeKey's answer as the step's detail: the key's ARN, state, usage
 * and spec. `key_unavailable` unless it is a symmetric encryption key in a
 * usable state (as KMS's own `DisabledException` and
 * `InvalidKeyUsageException` are).
 */
function describeKeyDetail(
  reply: unknown,
  keyId: string,
  b: KekBinding,
): string {
  const m = (reply as { KeyMetadata?: Record<string, unknown> } | null)
    ?.KeyMetadata;
  const text = (x: unknown) =>
    typeof x === "string"
      ? x.replace(/[^A-Za-z0-9_:/.-]/g, "").slice(0, 256)
      : "";
  const arn = text(m?.Arn) || keyId;
  const state = text(m?.KeyState) || "unknown";
  const usage = text(m?.KeyUsage) || "unknown";
  const spec = text(m?.KeySpec) || "unknown";
  if (!USABLE_STATES.has(state)) {
    throw new SecretsError(
      "key_unavailable",
      `KMS key ${arn} of keyring "${b.keyring}" is ${state}, not Enabled`,
      fieldsOf(b),
    );
  }
  if (usage !== "ENCRYPT_DECRYPT" || spec !== "SYMMETRIC_DEFAULT") {
    throw new SecretsError(
      "key_unavailable",
      `KMS key ${arn} of keyring "${b.keyring}" has KeyUsage ${usage} and KeySpec ${spec}; it needs ENCRYPT_DECRYPT and SYMMETRIC_DEFAULT`,
      fieldsOf(b),
    );
  }
  return `${arn}: ${state}, ${usage}, ${spec}`;
}

/** The built-in `"aws-kms"` provider. */
export const kmsProvider: KekProvider = createKmsProvider();
