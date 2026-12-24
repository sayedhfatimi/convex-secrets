import {
  type CheckReport,
  type JobStatus,
  type KeyringDecl,
  Secrets,
  SecretsError,
} from "../../../src/client/index.js";
import { components, internal } from "./_generated/api";

/**
 * Helpers for the live steps (`live.ts`). Nothing here returns or logs a
 * value, a data key, a ciphertext or a credential: results carry
 * identifiers, outcomes, error codes, causes and timings only, and error
 * text has AWS account ids masked, so a result can be pasted into
 * `docs/verified-live.md` as it is.
 */

/** A deployment variable, read when called (so `convex env set` applies at once). */
export function need(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set on this deployment`);
  return value;
}

/** The live keys' shape: key ARNs in us-east-1 (an alias ARN or bare id is refused). */
const KEY_ARN = /^arn:aws:kms:us-east-1:\d{12}:key\/[A-Za-z0-9-]+$/;

/** Keys A and B (ARNs), read and checked per call. */
export function keys(): { A: string; B: string } {
  const read = (name: string) => {
    const arn = need(name);
    if (!KEY_ARN.test(arn)) {
      throw new Error(
        `${name} is not a key ARN in us-east-1 (arn:aws:kms:us-east-1:<12 digits>:key/<id>)`,
      );
    }
    return arn;
  };
  return { A: read("LIVETEST_KMS_KEY_A"), B: read("LIVETEST_KMS_KEY_B") };
}

/** Where KMS calls go: `override` when `LIVETEST_KMS_ENDPOINT` is set (local fakes only). */
export const kmsEndpoint = (): "aws" | "override" =>
  process.env.LIVETEST_KMS_ENDPOINT ? "override" : "aws";

/**
 * AWS answers an alias ARN in the IAM policy and an unmatched context
 * condition with the same denial, so `check()` lists both causes for any
 * refusal: `contextCauseListed` and `aliasCauseListed` show the causes are
 * offered, not which one applied. The evidence is the controlled change:
 * step 2 against `lt-a` (only `instance` differs), step 3 refused against
 * `expect: "ok"` (only the IAM policy differs).
 */
export const CAUSES_NOTE =
  "AWS's denial text is the same for an alias ARN and an unmatched context condition, so every refusal lists both causes; the flags show they are offered, not which applied. The evidence is the controlled difference: step 2's lt-b2 vs lt-a (only instance differs), step 3 refused vs expect ok (only the IAM policy differs).";

/** "A" or "B" for the test keys' ARNs, so results name keys without ARNs. */
export function label(arn: string): string {
  const { A, B } = keys();
  return arn === A ? "A" : arn === B ? "B" : "other";
}

/**
 * A KMS keyring on `keyId` with the fixed context `{ instance }` (the IAM
 * policy allows `lt-1` only). `recorded` uses the recording callback
 * (`credentials.recorded`) instead of `awsEnvCredentials`.
 */
export function kmsRing(
  keyId: string,
  opts: { instance?: string; recorded?: boolean; releasable?: boolean } = {},
): KeyringDecl {
  return {
    kek: "aws-kms",
    keyId,
    credentials: opts.recorded
      ? { action: internal.credentials.recorded }
      : { query: internal.credentials.aws },
    context: { instance: opts.instance ?? "lt-1" },
    ...(opts.releasable ? { releasable: true } : {}),
  };
}

/**
 * A `Secrets` client for these keyrings, built per call. With
 * `LIVETEST_KMS_ENDPOINT` set (local rehearsals only; it must be unset on
 * the cloud deployment), every KMS keyring's calls go to that fake.
 */
export function client(keyrings: Record<string, KeyringDecl>): Secrets {
  const endpoint = process.env.LIVETEST_KMS_ENDPOINT;
  const kms = Object.keys(keyrings).filter(
    (k) => keyrings[k]?.kek === "aws-kms",
  );
  return new Secrets(components.secrets, {
    keyrings,
    ...(endpoint && kms.length > 0
      ? { testEndpoints: Object.fromEntries(kms.map((k) => [k, endpoint])) }
      : {}),
  });
}

/** A run id: base-36 milliseconds, so names are fresh on every run. */
export const runId = () => Date.now().toString(36);

/** A random test value (24 bytes, base64url). Never returned. */
export function testValue(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** SHA-256 of a string, hex. */
export async function sha256(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * `a === b` for secrets, in time independent of where they differ: both
 * are hashed first, so the lengths compared are fixed.
 */
export async function sameSecret(a: string, b: string): Promise<boolean> {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

/** Error or report text with AWS account ids masked. */
export const redact = (s: string): string =>
  s.replace(/\b\d{12}\b/g, "<account>").slice(0, 600);

/** Substrings that identify two of `check()`'s ranked causes. */
export const CONTEXT_CAUSE = "encryption-context condition";
export const ALIAS_CAUSE = "names an alias ARN";

export type Failure = { code: string; message: string; causes?: string[] };

export function failureOf(e: unknown): Failure {
  if (e instanceof SecretsError) {
    return {
      code: e.code,
      message: redact(e.message),
      ...(e.causes === undefined ? {} : { causes: [...e.causes] }),
    };
  }
  const message = e instanceof Error ? e.message : String(e);
  return { code: "unexpected", message: redact(message) };
}

export type Op = {
  op: string;
  ok: boolean;
  ms: number;
  code?: string;
  causes?: string[];
  message?: string;
  [detail: string]: unknown;
};

/** A step's record: each operation's outcome and latency, and its expectations. */
export class Run {
  readonly ops: Op[] = [];
  readonly expectations: Record<string, boolean> = {};
  readonly started = Date.now();

  constructor(
    readonly step: string,
    readonly id: string,
  ) {}

  /**
   * Runs `fn`, timing it, and records its outcome: `describe`'s fields on
   * success (identifiers and counts only), the error's code, causes and
   * text on failure. Returns the result, or `undefined` when it threw.
   */
  async op<T>(
    name: string,
    fn: () => Promise<T>,
    describe?: (r: T) => Record<string, unknown>,
  ): Promise<{ ok: true; value: T } | { ok: false; failure: Failure }> {
    const t = Date.now();
    try {
      const value = await fn();
      this.ops.push({
        op: name,
        ok: true,
        ms: Date.now() - t,
        ...(describe ? describe(value) : {}),
      });
      return { ok: true, value };
    } catch (e) {
      const failure = failureOf(e);
      this.ops.push({ op: name, ok: false, ms: Date.now() - t, ...failure });
      return { ok: false, failure };
    }
  }

  expect(name: string, holds: boolean): void {
    this.expectations[name] = holds;
  }

  result(details: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      step: this.step,
      runId: this.id,
      at: new Date(this.started).toISOString(),
      pass: Object.values(this.expectations).every(Boolean),
      expectations: this.expectations,
      kmsEndpoint: kmsEndpoint(),
      ...details,
      ops: this.ops,
      totalMs: Date.now() - this.started,
    };
  }
}

/** A check report as results show it: step details and causes redacted. */
export function checkSummary(report: CheckReport) {
  return report.map((r) => ({
    keyring: r.keyring,
    kind: r.kind,
    ok: r.ok,
    ...(r.latencyMs === undefined ? {} : { latencyMs: r.latencyMs }),
    steps: r.steps.map((s) => ({
      step: s.step,
      ok: s.ok,
      ...(s.detail === undefined ? {} : { detail: redact(s.detail) }),
    })),
    ...(r.versions === undefined ? {} : { versions: r.versions }),
    ...(r.causes === undefined ? {} : { causes: r.causes }),
    contextCauseListed: (r.causes ?? []).some((c) => c.includes(CONTEXT_CAUSE)),
    aliasCauseListed: (r.causes ?? []).some((c) => c.includes(ALIAS_CAUSE)),
  }));
}

/** A rotation job as results show it. */
export const jobSummary = (j: JobStatus | null) =>
  j === null
    ? { job: null }
    : {
        finished: j.finished,
        done: j.done,
        unavailableCount: j.unavailableCount,
        unavailable: j.unavailable.map((u) => ({
          ...u,
          reason: redact(u.reason),
        })),
        ...(j.error === undefined ? {} : { error: redact(j.error) }),
        runMs:
          j.finishedAt === undefined ? undefined : j.finishedAt - j.startedAt,
      };

export const sleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));
