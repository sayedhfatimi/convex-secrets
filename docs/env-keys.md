# Env keys

An env keyring's key-encryption keys (KEKs) live in one environment variable of the deployment, `SECRETS_KEKS`, which the app passes to the component in `convex.config.ts`. This page gives the variable's syntax, how versions work, how to add and retire one, and its limits.

## The variable

`SECRETS_KEKS` holds comma-separated entries, one per keyring and version:

```
<keyring>:<version>:<base64 of 32 bytes>
```

For example `app:1:<key>,app:2:<key>,settings:1:<key>`, with whitespace around an entry allowed. The keyring part is any valid keyring name (an entry for a keyring the options don't declare is parsed, checked and unused), the version a positive integer, and the key standard base64 (padded) of exactly 32 random bytes. Each keyring has its own entries, so two env keyrings never share key material, and rotating one leaves the others alone.

- **New wraps use the keyring's highest version.** A new group's DEK, a moved group's and a KEK rotation's are all wrapped under it.
- **Unwraps use the group's own version**, stored with the group. A group stays readable as long as its version's entry stays in the variable.
- The variable is optional. An app whose keyrings are all KMS leaves it unset. An env keyring whose entries are missing fails at first use with `key_unavailable` (`SECRETS_KEKS is not set`, or `SECRETS_KEKS has no key for keyring "app"`), and so does its check.
- A malformed entry fails with `invalid_argument`, naming the entry by its position and its keyring, never by its text, since a mistyped entry can hold key bytes anywhere. The whole variable is read at once, so one bad entry fails every env keyring's calls, not only its own keyring's: the keyring named in the error may not be the one you called.

**It holds at most 8 KiB**, Convex's limit for an environment variable's value: about 120 entries. Retire versions no group uses any more (below) rather than letting the variable grow.

## Passing it to the component

The component reads only its own environment, which the app passes in `convex.config.ts`. The app declares the variable as optional and passes it as `app.env.SECRETS_KEKS`, a reference each deployment resolves from its own environment:

```ts
// The app declares the variable too, and binds it rather than passing a
// literal. Optional on both sides: an app with only KMS keyrings leaves it unset.
const app = defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } });
app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } });
```

Never pass a literal, and never read `process.env.SECRETS_KEKS` in `convex.config.ts`: either is baked into the pushed config, key included. Reading `app.env.SECRETS_KEKS` throws when the app doesn't declare the variable.

## Making a key

32 random bytes from a cryptographic generator, base64-encoded, piped straight into the deployment's environment. `convex env set` reads the value from stdin when none is given, so the key is never printed, never in shell history and never in a process's arguments:

```sh
printf 'app:1:%s' "$(openssl rand -base64 32)" | npx convex env set SECRETS_KEKS
```

The CLI accepts an empty stdin too, so confirm with [`check`](check.md) that the keyring's `keks present` step passes.

- **One key per deployment.** Dev, preview and prod each get their own, so a dev database and a prod key never meet.
- **Keep a copy** where you keep your other production keys (a password manager or a secret store). A lost version makes every group still under it unreadable, for good.
- The variable is readable by anyone who can read the deployment's environment variables, in the dashboard or with the CLI: that is who holds an env keyring's keys ([Security](security.md)).

## Adding a version and rotating

1. Add the new entry beside the old ones, keeping them: `app:1:<old>,app:2:<new>`. Pipe the current list and the new entry back in, so neither key is printed. `env set` from stdin replaces the whole value, and `env get` of an unset variable prints nothing and still succeeds, so the command stops unless the current list was read:

   ```sh
   old="$(npx convex env get SECRETS_KEKS)" && [ -n "$old" ] && printf '%s,app:2:%s' "$old" "$(openssl rand -base64 32)" | npx convex env set SECRETS_KEKS
   ```

   Then run `check`: the `versions` step lists both.
2. New groups are wrapped under version 2 from the next call. Existing groups still read with version 1.
3. Run [`rotateKek`](rotation.md#rotating-a-keyrings-kek) for the keyring: a job re-wraps every group under version 2, the DEKs and values unchanged.
4. When the job is `finished` with `unavailableCount: 0`, run `rotateKek` once more, as defence in depth, once no call started before version 2 was added can still be running: an action can run for up to 30 minutes, so wait at least that long after the change. A `rotateGroup` or `moveGroup` overlapping the job is refused (call it again), but a new group made under version 1 by such a call can land after the first job passed it. Once that job is `finished`, page `events` back to its `startedAt` and confirm there is no `kek_rotated` event for the keyring; the job's `done` counts groups already on version 2 too, so it doesn't tell ([Rotation](rotation.md#rotating-a-keyrings-kek)). Then every group is under version 2: remove the old entry. [`check`](check.md) then reports `groupsNeedingMissingVersions: 0`. Rotation keeps each data key, so a backup taken before it holds the current data keys wrapped under the old version: if a copy of that version may survive anywhere (a leak is the usual reason to rotate), also run `rotateGroup` for each group before removing it, and destroy every copy of the old version ([Security](security.md#old-keys-and-backups)). After a leak, that only protects values written afterwards: rotate the values themselves at their source too.

```ts
/**
 * Re-wraps every `app` group under the keyring's highest KEK version, after
 * a new version was added to `SECRETS_KEKS`. Returns the job's id; the job
 * runs on the scheduler, 100 groups a page. Running it again resumes an
 * unfinished job.
 */
export const rotateAppKek = internalMutation({
  args: {},
  returns: v.object({ jobId: v.string() }),
  handler: async (ctx) => {
    return await secretsFor().rotateKek(ctx, { keyring: "app" });
  },
});
```

A version removed too early makes its groups fail with `key_unavailable` naming the keyring and version; put the entry back and they read again. Nothing is lost while the key itself is kept.

## Reading at query time

An env keyring's groups can be read in a query or a mutation, since nothing leaves the deployment. The example keeps the app's own webhook signing secret on the `app` keyring and checks a delivery's signature in a query:

```ts
/**
 * The app's own inbound-webhook signing secret: one app-wide value on the
 * `app` env keyring (no tenant), which, unlike a KMS keyring's, can be read
 * in a query or mutation too.
 */
const WEBHOOK_SECRET = { group: "app:webhooks", name: "signing" };
```

```ts
/**
 * Whether `signature` (hex HMAC-SHA256 of `body`) was made with the webhook
 * signing secret. A query: the secret is read and used here, and only the
 * answer leaves. The app's HTTP action calls it with `ctx.runQuery` before
 * acting on a delivery.
 */
export const verifyWebhook = internalQuery({
  args: { body: v.string(), signature: v.string() },
  returns: v.boolean(),
  handler: async (ctx, { body, signature }): Promise<boolean> => {
    const got = await secretsFor().get(ctx, WEBHOOK_SECRET);
    if (!got.ok) throw new Error("the webhook signing secret is not set");
    const mac = fromHex(signature);
    if (mac === null) return false;
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(got.value),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
    // `verify` compares in constant time.
    return await crypto.subtle.verify("HMAC", key, mac, enc.encode(body));
  },
});
```

A put from a mutation needs the group to exist already: a new group needs a new DEK, made only in an action ([Reads and writes](reads-and-writes.md)). `setWebhookSecret` is an action for that reason; a group made ahead with `createGroup` takes puts from mutations too ([Groups and secrets](groups-and-secrets.md#making-a-group-ahead)).
