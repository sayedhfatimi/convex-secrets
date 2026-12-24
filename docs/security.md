# Security

This page says what the encryption protects against and, as plainly, what it doesn't. It then covers what the component keeps and what it never keeps, where randomness comes from, released keys, and the rules for keys, names and the `SECRETS_KEKS` variable. Its shape follows the security page of [`convex-secret-store`](https://www.npmjs.com/package/convex-secret-store), whose honesty about limits this one keeps.

## What it protects against

- **A copy of the database without the keys.** A backup, an export, a snapshot or a leaked table holds ciphertexts and wrapped data keys only. Without the deployment's `SECRETS_KEKS`, or access to its KMS keys, they are useless.
- **A ciphertext moved to another row.** Each value is bound to its tenant, group and name. Each wrapped data key is bound to its tenant, group and keyring, and to the key that wrapped it: for an env keyring, all of these through its associated data, which names the key version; for KMS, the names through the encryption context, and the key through the key id KMS records in the wrapped blob and the `KeyId` the component pins on `Decrypt`. A ciphertext or wrapped key copied alone into another row, tenant, group or keyring, or a ciphertext copied alone into another deployment, fails with `integrity`; a wrapped key fails in another deployment only if that deployment doesn't hold its key. A ciphertext never opens as the wrong secret ([Stored format](format.md#associated-data)).
- **With KMS, one tenant's or instance's credentials opening another's,** where the IAM policy conditions on the encryption context (`cs:tenant`, or a fixed entry such as an instance id) ([AWS KMS](aws-kms.md#a-least-privilege-iam-policy)).
- **With KMS, a stolen database together with a stolen `SECRETS_KEKS`** (or any other copy of an env keyring's keys), for the groups on KMS keyrings: a KMS key never leaves AWS, so unwrapping needs live AWS credentials that the IAM policy allows, and each use is in CloudTrail. A refused call is in CloudTrail too, but in the live test the four refused `GenerateDataKey` calls were logged with no request parameters, so without their encryption context ([Verified live](verified-live.md#step-6-cloudtrail)).

## What it doesn't protect against

- **Anyone who can change the deployment's code or read its environment.** They can call the component like your app does, read `SECRETS_KEKS`, or read the AWS keys your credentials callback returns. Convex dashboard admins and anyone holding a deploy key are in this group. That is the boundary: the component keeps secrets from people who have the data but not the deployment.
- **With KMS, a stolen database together with the AWS access keys your credentials callback returns.** Those keys unwrap as your deployment does, wherever they are used, until you revoke them in IAM. A copy of an environment that holds them (a `.env` file, a dump of the deployment's variables) is in this group too: revoke the keys when it leaks.
- **A backup restored with a key you kept** ([Old keys and backups](#old-keys-and-backups)).
- **A snapshot imported into another deployment that shares its key.** Nothing deployment-specific is bound into a ciphertext or a wrapped data key. If two deployments (dev and prod, say) share an env KEK or a KMS key, a snapshot of one's tables, imported into the other, opens there. Deployment isolation needs a separate key per deployment, for KMS keyrings too ([Rules for keys and names](#rules-for-keys-and-names)).
- **A released key once it has left Convex.** Whoever holds it opens the group's values with no further check, until the group's data key is rotated ([Releasing keys](releasing-keys.md)).
- **A value once your function has it.** What your code does with a value (logging it, returning it to a client, sending it to the wrong host) is your app's. The samples use values on the server only and return none.
- **A malicious release of this package.** It runs inside your deployment with your keys. Pin the version with your lockfile, and read the changelog before upgrading.
- **Names, hints and events,** which are plain text: tenant, group and secret names, the keyring, hints and event fields are stored unencrypted, appear in errors, and (for KMS) in CloudTrail. Use ids for names, and keep hints to what you would show on screen.
- **Reads that leave no trace.** Events record changes and releases, not reads, and they are rows anyone with the deployment can change: a forensic trail, not tamper-evident proof ([Events](events.md)).

## What the component keeps, and never keeps

- In its tables: ciphertexts, wrapped data keys, the key version or KMS key ARN that wrapped each, names, hints, times, events, rotation jobs and the non-secret keyring config (with each credentials callback as a function handle).
- **Never**, in a table, a log line, an error, an event, a job or a scheduled function's arguments: a value, a data key, a key-encryption key or a credential. A data key exists unwrapped only in memory, for one call. The component zeroes the byte arrays it holds a data key in, and the copies of keys and values it makes for WebCrypto, once done with them. That is best effort: WebCrypto and the JavaScript runtime may hold copies of their own, and a value, a released key, the text of `SECRETS_KEKS` and the base64 data key in a KMS request or reply are strings, which can't be zeroed at all. KMS error text is scrubbed of the call's credentials; your callback's own error text is dropped.
- AWS credentials are asked for on each KMS call and used for that call only.

## Randomness

In a query or a mutation, `crypto.getRandomValues` is a stream seeded once per call from the backend's secure generator, and the seed is recorded with the call, so the call can be replayed: queries and mutations never get the system's generator. In an action, `getRandomValues` and `crypto.subtle.generateKey` both draw from it. **That is why data keys are made only in actions**: by `generateKey` for an env keyring, by KMS `GenerateDataKey` for a KMS keyring, never in a query or a mutation. A value's 96-bit nonce comes from `getRandomValues` wherever the put runs; in a mutation that is the seeded stream, which keeps nonces unique, and a nonce needn't be secret ([Reads and writes](reads-and-writes.md#why-a-data-key-is-made-only-in-an-action)).

## Old keys and backups

A KEK rotation (`rotateKek`) and a move (`moveGroup`) re-wrap a group's data key, but **keep the data key itself**, so every ciphertext stays as it was. A backup or export taken before them holds the data key wrapped under the old key: with the old key still around, that backup's wrapped data key opens the group's **current** ciphertexts too.

- **To cut an old key off,** run `rotateKek` (or the move), then [`rotateGroup`](rotation.md#rotating-a-groups-dek) for each group, which gives it a new data key and re-encrypts its values (and invalidates every key released before), then retire the old key: remove its `SECRETS_KEKS` version, or disable and schedule deletion of the old KMS key. Only then does an old backup stop opening anything current, and only if **every** copy of the old key is destroyed: your saved copies, old exports of the environment, a password manager's history.
- **`deleteGroup` doesn't reach backups.** It removes the group's wrapped data key from the live tables, but a restored backup still holds it, and opens the group's old values while the key that wrapped it exists. Only retiring that key (the env version, or the KMS key: the tenant's own key, for crypto-shredding one tenant) shreds the backups, and again only once every copy of it is gone.
- **After a leak, retiring the key protects nothing already taken.** Removing a version from `SECRETS_KEKS` does nothing to the copy an attacker holds: with it and a backup, they open every value the backup holds. `rotateGroup` and retiring the key stop the leaked copy from opening values written after, and the values themselves must be rotated at their source (a new API key, a new exchange key), as for a leaked released key below.

## Released keys

A released key leaves the component's protection. It must reach the worker over an authenticated channel (HTTPS, with a credential only the worker holds), **never in a boot script or user data**, which any process on the VM can read from the provider's metadata service for the life of the VM, and never in a browser. Only a keyring declared `releasable: true` allows a release, each release is an event, and rotating the group's data key cuts a leaked key off from future values; the values it already opened must be rotated at their source.

## Rules for keys and names

- **Declare `SECRETS_KEKS` on the app, optional, and pass it as `app.env.SECRETS_KEKS`, never a literal** (nor `process.env.SECRETS_KEKS` read in `convex.config.ts`): a literal is baked into the pushed config, key included ([Env keys](env-keys.md#passing-it-to-the-component)).
- **`SECRETS_KEKS` holds at most 8 KiB, about 120 entries.** Retire versions no group uses after a rotation.
- **One key per deployment**, kept where you keep your other production keys: a lost version makes its groups unreadable for good. Never share a key between deployments, an env KEK or a KMS key: nothing deployment-specific is bound into the stored format, so a snapshot of one deployment's tables opens in any other that holds its key.
- **Keyring names are permanent.** A name is bound into every wrapped data key's associated data and every KMS encryption context, so renaming a keyring means moving its groups to a new one ([Keyrings](keyrings.md#names-are-permanent)).
- **A KMS keyring's fixed context values must stay the same for the life of the data**: a data key wrapped under one context can't be unwrapped under another ([AWS KMS](aws-kms.md#the-encryption-context)).
- **Name the key ARN, never an alias ARN,** in both the keyring and the IAM policy. The component pins the ARN stored with each group, so repointing an alias never breaks or redirects an existing group.
- **Tenant and group come from your function, never a client's arguments** ([Tenants](tenants.md#where-it-comes-from)).
- **Test endpoints** accept only `http://` to a private address or a single-label host, so the app's real AWS keys are never sent to a public host by a test setting.
