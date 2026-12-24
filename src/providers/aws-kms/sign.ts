// The signer is ported from convex-fleet 0.6.0 (src/providers/aws/query.ts,
// `signedSend` and `awsJson`), same author, Apache-2.0.
import { AwsClient } from "aws4fetch";

/** The KMS operations this package calls. */
export type KmsOp =
  | "GenerateDataKey"
  | "Encrypt"
  | "Decrypt"
  | "ReEncrypt"
  | "DescribeKey";

/** The AWS keys a call is signed with (a `keyArn` beside them is ignored). */
export type AwsKeys = {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
};

/**
 * Where a call to `region` goes: KMS's regional host, or a test endpoint
 * (`pc.endpoint`, the fake over HTTP), whose path is replaced by `/`. The
 * region comes from a parsed key ARN, so it is a region code, never a host
 * fragment.
 */
export function kmsUrl(region: string, endpoint?: string): string {
  if (endpoint !== undefined) return new URL("/", endpoint).toString();
  return `https://kms.${region}.amazonaws.com/`;
}

/** SigV4's `YYYYMMDDTHHMMSSZ` for a time in ms (the caller's clock, never read here). */
export function amzDate(at: number): string {
  return new Date(at).toISOString().replace(/[:-]|\.\d{3}/g, "");
}

/**
 * One awsJson1_1 KMS request, signed: `POST /`, `X-Amz-Target:
 * TrentService.<op>`, the JSON body as a string. The service and region are
 * named explicitly (`aws4fetch` would infer them from the host, and sign for
 * `us-east-1` when it can't, as for a test endpoint), the time is the
 * caller's, and `retries: 0`: the request is only signed here, and sent by
 * the caller on its own `fetch` (`AwsClient.fetch` would use the global one
 * and retry only on 5xx and 429, never on KMS's throttling, an HTTP 400).
 */
export async function signKms(
  keys: AwsKeys,
  a: { url: string; region: string; op: KmsOp; body: string; now: number },
): Promise<Request> {
  const client = new AwsClient({
    accessKeyId: keys.accessKeyId,
    secretAccessKey: keys.secretAccessKey,
    ...(keys.sessionToken === undefined
      ? {}
      : { sessionToken: keys.sessionToken }),
    service: "kms",
    region: a.region,
    retries: 0,
  });
  return client.sign(a.url, {
    method: "POST",
    headers: {
      "content-type": "application/x-amz-json-1.1",
      "x-amz-target": `TrentService.${a.op}`,
    },
    body: a.body,
    aws: { service: "kms", region: a.region, datetime: amzDate(a.now) },
  });
}
