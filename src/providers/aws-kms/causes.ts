import type { KmsOp } from "./sign.js";

/**
 * Likely fixes for a KMS refusal, most likely first. AWS answers an alias
 * ARN in the IAM policy, a context condition that doesn't match, a missing
 * allow and a key policy without the IAM statement with the same implicit
 * deny, so this ranks causes and never claims one. Recorded live
 * (2026-12-24): an alias ARN in the IAM policy and a context mismatch gave
 * the identical `AccessDeniedException` ("… because no identity-based policy
 * allows the kms:<Op> action. Go to <console link> for complete details …");
 * the key-policy and other-account causes were not provoked.
 */

/** The IAM actions an operation needs. */
function actionsOf(op: KmsOp): string {
  return op === "ReEncrypt"
    ? "kms:ReEncryptFrom on the source key and kms:ReEncryptTo on the destination key (one principal holding both)"
    : `kms:${op}`;
}

const ALIAS =
  "the IAM policy names an alias ARN; it must name the key ARN (arn:aws:kms:<region>:<account>:key/<id>): an alias ARN in Resource covers the alias, not the key";
const CONTEXT =
  "the IAM policy's encryption-context condition doesn't match this keyring's context: the keys are cs:keyring, cs:group, cs:tenant (when the call has a tenant) and the keyring's fixed context entries; condition values are case-sensitive under StringEquals";
const KEY_POLICY =
  'the key policy lacks the statement that lets IAM policies grant access ("enable IAM policies", allowing the account root kms:*), so no IAM policy applies';
const ACCOUNT =
  "the credentials belong to another AWS account than the key's, and the key policy doesn't allow that account";

/** Ranked likely fixes for a refused `op`; none for a code that isn't a refusal. */
export function causesFor(
  op: KmsOp,
  awsCode: string,
  message: string,
): string[] {
  switch (awsCode) {
    case "UnrecognizedClientException":
      return [
        "the access key id is unknown or deactivated: check the keys the credentials callback returns",
        "temporary credentials were returned without their session token",
        "the credentials are for another partition or a disabled region",
      ];
    case "InvalidSignatureException":
    case "IncompleteSignature":
      return [
        "the secret access key doesn't belong to the access key id",
        "the credentials carry stray whitespace or quotes",
        "a proxy changed the request after it was signed",
      ];
    case "MissingAuthenticationTokenException":
      return [
        "the request carried no credentials (the credentials callback returned no access key, or the request was sent unsigned)",
        "a proxy removed the Authorization header on the way to KMS",
      ];
    case "ExpiredTokenException":
      return [
        "the session token has expired: the credentials callback must return fresh temporary credentials for each call",
      ];
    case "AccessDeniedException":
      break;
    default:
      return [];
  }
  const allow = `the IAM policy doesn't allow ${actionsOf(op)} on the key`;
  const ranked =
    op === "DescribeKey"
      ? [
          "a DescribeKey allow that carries an encryption-context condition never matches (DescribeKey has no context): give DescribeKey a statement of its own with no context condition, or leave it out (it is optional)",
          ALIAS,
          allow,
          KEY_POLICY,
          ACCOUNT,
        ]
      : [ALIAS, CONTEXT, KEY_POLICY, allow, ACCOUNT];
  if (/explicit deny/i.test(message)) {
    ranked.unshift(
      "an explicit deny refuses it (an identity policy, a permissions boundary, a service control policy or the key policy): an allow cannot override it",
    );
  }
  return ranked;
}
