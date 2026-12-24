// The awsJson1_1 caller is ported from convex-fleet 0.6.0
// (src/providers/aws/query.ts, `awsJson`; src/shared/http.ts,
// `providerFetch`), same author, Apache-2.0, with KMS's own retries.

import { endpointSecrets } from "../../shared/endpoints.js";
import { SecretsError, type SecretsErrorFields } from "../../shared/errors.js";
import { sized } from "../../shared/http.js";
import { scrub } from "../../shared/scrub.js";
import type { ProviderContext } from "../types.js";
import { causesFor } from "./causes.js";
import { classifyKms } from "./errors.js";
import { type AwsKeys, type KmsOp, kmsUrl, signKms } from "./sign.js";

/** Attempts per call, the first included. */
export const MAX_ATTEMPTS = 3;
/** The longest wait between attempts. */
export const BACKOFF_CAP_MS = 2000;
/** The backoff base after a throttling reply. */
export const THROTTLE_BASE_MS = 1000;
/** The backoff base after anything else retried. */
export const RETRY_BASE_MS = 100;
/** The longest AWS message kept in an error, after scrubbing. */
export const MAX_ERROR_MESSAGE = 1000;

export type KmsCallOptions = {
  /** What a thrown error names (identifiers only); default the keyring. */
  fields?: SecretsErrorFields;
  /** The jitter source, in [0, 1); default `Math.random`. */
  random?: () => number;
  /** Replaces `pc.fetch` (the fake KMS's `fetch`). */
  fetch?: typeof fetch;
  /** Strings scrubbed from an error besides the credentials (an Encrypt's plaintext). */
  secrets?: string[];
};

/**
 * The wait before attempt `n + 1` (`n` from 0): full jitter,
 * `random() × min(2000, base × 2^n)` ms, base 1000 after throttling and 100
 * otherwise.
 */
export function backoffMs(
  n: number,
  throttled: boolean,
  random: () => number,
): number {
  const base = throttled ? THROTTLE_BASE_MS : RETRY_BASE_MS;
  return random() * Math.min(BACKOFF_CAP_MS, base * 2 ** n);
}

const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

/**
 * The AWS error code of each failure `kmsCall` threw, kept beside the error
 * rather than on it (a `SecretsError` carries no AWS code past this
 * provider) and never parsed back out of its text.
 */
const awsCodes = new WeakMap<SecretsError, string>();

/** The AWS code KMS refused with, when `e` is a `kmsCall` failure that had one. */
export function kmsCodeOf(e: unknown): string | undefined {
  return e instanceof SecretsError ? awsCodes.get(e) : undefined;
}

/**
 * The keys a request names, as an error's words: ` on key <KeyId>`, or for
 * ReEncrypt ` from key <SourceKeyId> to key <DestinationKeyId>`; `""` when
 * it names none.
 */
function keysNamed(
  op: KmsOp,
  body: unknown,
  clean: (s: string) => string,
): string {
  const r = (typeof body === "object" && body !== null ? body : {}) as Record<
    string,
    unknown
  >;
  const key = (v: unknown) =>
    typeof v === "string" && v !== "" ? clean(v) : undefined;
  if (op === "ReEncrypt") {
    const from = key(r.SourceKeyId);
    const to = key(r.DestinationKeyId);
    if (from !== undefined && to !== undefined) {
      return ` from key ${from} to key ${to}`;
    }
    const one = from ?? to;
    return one === undefined ? "" : ` on key ${one}`;
  }
  const k = key(r.KeyId);
  return k === undefined ? "" : ` on key ${k}`;
}

/** What failed on the last attempt. */
type Failure = {
  code: SecretsError["code"];
  retry: boolean;
  throttled: boolean;
  /** The AWS code, else `HTTP <status>`, else `no reply`. */
  what: string;
  awsCode: string;
  message: string;
};

/**
 * One KMS operation: `POST` to the region's KMS host (or `pc.endpoint`),
 * signed for `kms` in `region` at `pc.now()`, sent on the context's `fetch`
 * with a buffered body and a timeout (`sized`). Throttling, timeouts,
 * internal errors, every 5xx, a bare 429 and replies that never came are
 * retried, at most `MAX_ATTEMPTS` attempts in all, waiting `backoffMs`
 * through `pc.sleep`; anything else throws at once. A request that can't be
 * signed (a credential no header can carry) is `credentials_failed`, in
 * fixed text. Returns the parsed reply. Every error is a `SecretsError`
 * whose text is scrubbed of the credentials and cut to `MAX_ERROR_MESSAGE`;
 * an `access_denied` carries ranked `causes`, a `key_unavailable` names the
 * key (or keys) the request named.
 */
export async function kmsCall(
  pc: ProviderContext,
  creds: AwsKeys,
  region: string,
  op: KmsOp,
  body: unknown,
  opts: KmsCallOptions = {},
): Promise<unknown> {
  const send = opts.fetch ?? pc.fetch ?? defaultFetch;
  const random = opts.random ?? Math.random;
  const fields = opts.fields ?? { keyring: pc.keyring };
  const keyring = fields.keyring ?? pc.keyring;
  const secrets = [
    creds.accessKeyId,
    creds.secretAccessKey,
    creds.sessionToken,
    ...endpointSecrets(pc.endpoint),
    ...(opts.secrets ?? []),
  ].filter((s): s is string => typeof s === "string" && s !== "");
  const clean = (s: string) => scrub(s, secrets).slice(0, MAX_ERROR_MESSAGE);
  const url = kmsUrl(region, pc.endpoint);
  const text = JSON.stringify(body);

  const fail = (f: Failure, attempts: number): SecretsError => {
    const message = clean(f.message);
    const after = attempts > 1 ? ` after ${attempts} attempts` : "";
    const why = message === "" ? "" : `: ${message}`;
    // A key refusal names the key the request named, which AWS's own text
    // may not ("Invalid arn us-east-1"); a key ARN is an identifier.
    const on = f.code === "key_unavailable" ? keysNamed(op, body, clean) : "";
    const out: SecretsErrorFields = { ...fields };
    if (f.code === "access_denied") {
      out.causes = causesFor(op, f.awsCode, message);
    }
    const err = new SecretsError(
      f.code,
      `KMS ${op} failed for keyring "${keyring}"${on}${after} (${clean(f.what)})${why}`,
      out,
    );
    if (f.awsCode !== "") awsCodes.set(err, f.awsCode);
    return err;
  };

  /** One signed attempt: the parsed reply, or what failed. */
  const once = async (): Promise<{ reply: unknown } | Failure> => {
    let req: Request;
    try {
      req = await signKms(creds, {
        url,
        region,
        op,
        body: text,
        now: pc.now(),
      });
    } catch {
      // A credential that can't go in a header (a newline in the access key
      // id or session token) fails here, in an error that quotes the
      // header: fixed text instead, never the cause.
      throw new SecretsError(
        "credentials_failed",
        `KMS ${op} for keyring "${keyring}" could not be signed: the AWS credentials are not usable`,
        fields,
      );
    }
    let res: Response;
    try {
      res = await send(req.url, await sized(req));
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      return {
        code: "kms_unavailable",
        retry: true,
        throttled: false,
        what: "no reply",
        awsCode: "",
        message: message || "the request got no reply",
      };
    }
    const reply = await res.text().catch(() => "");
    if (res.ok) {
      try {
        return { reply: JSON.parse(reply) as unknown };
      } catch {
        // A 200 that isn't JSON (a proxy's page, a cut reply).
        throw new SecretsError(
          "kms_unavailable",
          `KMS ${op} for keyring "${keyring}" replied with a body that is not JSON`,
          fields,
        );
      }
    }
    const c = classifyKms(
      res.status,
      reply,
      res.headers.get("x-amzn-errortype"),
    );
    return {
      code: c.code,
      retry: c.retry,
      throttled: c.throttled,
      what: c.awsCode === "" ? `HTTP ${res.status}` : c.awsCode,
      awsCode: c.awsCode,
      message: c.message,
    };
  };

  for (let attempt = 1; ; attempt++) {
    const outcome = await once();
    if ("reply" in outcome) return outcome.reply;
    if (!outcome.retry || attempt >= MAX_ATTEMPTS) throw fail(outcome, attempt);
    await pc.sleep(backoffMs(attempt - 1, outcome.throttled, random));
  }
}
