# Check

`check()` runs a readiness round trip through each keyring and reports, step by step, what worked and what didn't. Run it after setting up a deployment, after changing keys or IAM policies, and as a readiness gate before your app goes live. It stores nothing but one `check` event a keyring.

```ts
/**
 * Whether each keyring is ready: for `app` the KEK versions present, for
 * `users` the AWS key, the KMS key and a round trip. Run it from the
 * dashboard or `npx convex run usage:checkKeyrings` after changing keys.
 */
export const checkKeyrings = internalAction({
  args: {},
  handler: async (ctx): Promise<CheckReport> => {
    return await secretsFor().check(ctx);
  },
});
```

```sh
npx convex run usage:checkKeyrings
```

## What it does

For each declared keyring (or the one named), in order:

- **Env keyring:** `keks present` (the keyring has entries in `SECRETS_KEKS`), `versions` (the versions present), `round trip` (a new data key wrapped under the highest version, unwrapped, and a random probe sealed and opened under it), then `groups`: how many groups need a version that is missing, reported as `groupsNeedingMissingVersions`.
- **KMS keyring:** `credentials` (your callback answered, asked with purpose `check` about the keyring's `keyId`), `describe key` (the key's state, usage and spec: `Enabled`, or `Updating` for a multi-Region key whose primary Region is changing, passes), `generate data key`, `decrypt (pinned)` (pinned to the ARN `GenerateDataKey` answered with), `seal and open`, and `latencyMs`, the KMS round trip's time. It stops at the first failed step. When it finds the key itself unavailable (disabled, pending deletion, gone), a `groups` step counts the groups stored under it.

Nothing is written to the groups or secrets tables: the probe uses a group of its own that is never stored. One keyring's failure never stops the others; each report has its own `ok`.

## Reading a report

A failed step's `detail` is the error's code and message, scrubbed of credentials (`access_denied: …`, `key_unavailable: SECRETS_KEKS has no key for keyring "app"`).

- **`describe key` is optional.** `DescribeKey` carries no encryption context, so an IAM allow that conditions on one never matches it. When it is refused, the step passes with a note (`DescribeKey not allowed; usage and spec inferred from the round trip`); the round trip proves the key works. Give `kms:DescribeKey` a statement of its own with no context condition to see the key's state, usage and spec ([AWS KMS](aws-kms.md#a-least-privilege-iam-policy)).
- **Per-tenant keys are not probed.** The check asks about the keyring's `keyId`; a `keyArn` your callback returns for a tenant is used only in that tenant's calls.
- **The probe has no tenant.** It runs as the group `cs:check`, with no `cs:tenant` in its encryption context. An IAM policy with a `StringEquals` on `kms:EncryptionContext:cs:tenant`, or on any context key the probe doesn't carry, denies it, so `check()` fails while every tenant's calls work. Return separate credentials for purpose `check` whose policy allows the probe's context, or allow that context in your policy ([AWS KMS](aws-kms.md#a-least-privilege-iam-policy)).
- **Groups pinned to older keys are not probed.** A KMS group stays under the ARN that wrapped it until `rotateKek` moves it; `check()` reports those groups only when the key it probes is the one gone. Rotate, then check, to be sure every group is on the current key.

## When AWS refuses

AWS answers several different mistakes with the same `AccessDeniedException`: an IAM policy naming an alias ARN instead of the key ARN, an encryption-context condition that doesn't match, a missing allow for the operation, a key policy without the statement that enables IAM policies, credentials from another account. So the check never names one cause. It names the operation refused, and `causes` lists the likely fixes, most likely first:

1. The IAM policy names an alias ARN; it must name the key ARN.
2. The IAM policy's encryption-context condition doesn't match this keyring's context (`cs:keyring`, `cs:group`, `cs:tenant` when the call has a tenant, and the keyring's fixed entries; values are case-sensitive under `StringEquals`).
3. The key policy lacks the statement that lets IAM policies grant access.
4. The IAM policy doesn't allow the operation on the key.
5. The credentials belong to another AWS account than the key's, and the key policy doesn't allow that account.

An explicit deny in any policy comes first when AWS's message says so, since no allow overrides it. For `DescribeKey` the first cause is a context condition on its allow. An unknown access key, a bad signature, an expired session token or a request KMS found unsigned gets its own causes. The same `causes` come with an `access_denied` error from any other call ([Errors](errors.md)).
