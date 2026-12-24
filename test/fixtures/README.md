# KMS fixtures

Recorded AWS KMS replies that the KMS provider's tests parse (`test/kms.ts`
loads them). They let the tests run offline against what KMS really sends.

## The rule

Each file is `{ status, body, _source }`: the HTTP status, the JSON body (or
raw text), and where it came from. `_source` is never sent: a reply built
from a fixture carries only `status` and `body`. Every fixture is one of two
kinds:

- **Live**: captured from real AWS KMS on 2026-12-24 in `us-east-1` (Task 5a),
  then redacted. Its `_source` starts `live`. Every live reply came through
  this package's `kmsCall` at `f1fad9d`, called from an app action on a
  Convex cloud dev deployment, except `unsigned.json`: `kmsCall` always
  signs, so that one came from a raw unsigned request in the same spike.
- **Assumed**: a reply KMS was not provoked into sending, shaped from KMS's
  API reference and the audit's KMS section. Its `_source` is
  `assumed (not provoked live)`. A live capture replaces it when one exists.

A fixture is never written from memory, and never edited to make a test pass.

## Redaction

Before a live reply is committed, replace in it:

- the AWS account id, with `111122223333` (AWS's documented example);
- every blob (`CiphertextBlob`, `Plaintext`), with zero bytes of about the
  same length (a data key's `Plaintext` stays 32 bytes);
- key ids, with AWS's documented example ids: the spike's key `a` is
  `1234abcd-12ab-34cd-56ef-1234567890ab` (`KEY` in `test/kms.ts`) and key
  `b` is `0987dcba-09fe-87dc-65ba-ab0987654321` (`KEY2`);
- key material ids, with fixed placeholders (`a1b2c3d4…` for key `a`,
  `b2c3d4e5…` for key `b`);
- the authorization id in an `AccessDeniedException` (it appears twice: in
  the console link and at the end), with `exampleauthorizationid00N`;
- any credential, token or signature, also inside URLs and in base64 or
  percent-encoded form.

Keep everything else byte for byte: field order, unknown fields, the
messages and their punctuation are what the parser must cope with. The IAM
user's name (`convex-secrets-livetest`) and the request hashes quoted by
`InvalidSignatureException` stay: neither is a secret.

Check a change with:

```sh
grep -rEo '[0-9]{12}' test/fixtures/kms | grep -v 111122223333
grep -rE 'AKIA|ASIA' test/fixtures/kms
```

Both print nothing.

## Live (2026-12-24, us-east-1)

| File | Reply |
| --- | --- |
| `generateDataKey.ok.json` | `GenerateDataKey` under key `a`. Carries `KeyMaterialId` and `KeyOrigin` beside the fields the provider reads. |
| `decrypt.ok.json` | `Decrypt` pinned to key `a`. Carries `KeyMaterialId` and `KeyOrigin`. |
| `encrypt.ok.json` | `Encrypt` under key `b`. |
| `reEncrypt.ok.json` | `ReEncrypt` from key `a` to key `b`. Carries `SourceKeyMaterialId`, `DestinationKeyMaterialId`, `SourceKeyOrigin` and `DestinationKeyOrigin`. |
| `describeKey.ok.json` | `DescribeKey` of key `a`. `CreationDate` is fractional epoch seconds (`1798069065.058`); carries `CurrentKeyMaterialId`. |
| `generateDataKey.accessDenied.json` | A refused `GenerateDataKey`: HTTP 400 (not 403), `Message` with a capital M, ending in a console link and an authorization id. |
| `generateDataKey.accessDenied.aliasPolicy.json` | The same refusal when the IAM policy names the alias ARN: the same text, so the component can't tell the cause. |
| `generateDataKey.accessDenied.keyringContext.json` | The same refusal when the policy's `cs:keyring` context condition doesn't match: the same text again. |
| `decrypt.invalidCiphertext.json` | `Decrypt` under the wrong encryption context: `InvalidCiphertextException` with no message. |
| `decrypt.incorrectKey.json` | `Decrypt` pinned to a key that didn't wrap the blob: `IncorrectKeyException`. |
| `encrypt.invalidSignature.json` | `Encrypt` signed with a wrong secret: `InvalidSignatureException`, whose message quotes the canonical request and the string to sign. |
| `unrecognizedClient.json` | An unknown access key id: `UnrecognizedClientException`. |
| `generateDataKey.disabled.json` | A disabled key: `DisabledException`, "`<arn>` is disabled." |
| `generateDataKey.pendingDeletion.json` | A key pending deletion: `KMSInvalidStateException`, "`<arn>` is pending deletion." |
| `generateDataKey.crossRegion.json` | A `us-east-1` key ARN sent to `us-west-2`'s endpoint: `NotFoundException`, "Invalid arn us-east-1" (the ARN's region, not the endpoint's). |
| `unsigned.json` | A request with no `Authorization` header: `MissingAuthenticationTokenException`, "Missing Authentication Token". |

Every live error reply is an HTTP 400.

## Assumed (not provoked live)

| File | Reply |
| --- | --- |
| `throttling.json` | `ThrottlingException`, "Rate exceeded" (HTTP 400). |
| `bare.503.json` | An HTTP 503 with an empty body. |
| `kmsInternal.500.json` | `KMSInternalException` (HTTP 500). |
| `dependencyTimeout.json` | `DependencyTimeoutException` (HTTP 503). |
| `keyUnavailable.json` | `KeyUnavailableException` (HTTP 500). |
| `expiredToken.json` | `ExpiredTokenException`. |
| `validation.json` | `ValidationException` for a missing `KeyId`. |
| `limitExceeded.json` | `LimitExceededException`. |
| `unknownCode.json` | A code this package has never seen. |
| `decrypt.invalidCiphertext.namespaced.json` | `InvalidCiphertextException` with a namespaced, suffixed `__type`, as other AWS JSON services send. |
| `decrypt.accessDenied.json` | A refused `Decrypt`, shaped as the live refusals but without the console link. |
| `decrypt.pendingDeletion.json` | `Decrypt` under a key pending deletion. |
| `generateDataKey.notFound.json` | An unknown key under a policy that allows it. |
