# The credentials callback

How a KMS keyring gets AWS keys: your app's callback, which the component calls for each KMS call, and the helper that builds the common case. The component uses the answer for that one call, in memory, and keeps nothing: no key is written to a table, a job, a log line, an event or an error.

## `CredentialsHandle`

```ts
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
```

The `credentials` field of a KMS keyring: a reference to your internal query or internal action, as `{ query }` or `{ action }`. Every KMS call runs in an action, so either works: a query for keys in environment variables or your own tables, an action for keys that need a network call (AWS STS, a secret store).

**Behaviour:**

- The callback receives [`CredentialsArgs`](types.md#credentialsargs): declare its args with [`credentialsArgs`](#credentialsargs).
- It returns [`Credentials`](#credentials), or `null` when this deployment has no AWS key, which the component refuses with `credentials_failed`. Throw for any other failure; the component never passes your error's text on, since it may quote a secret: the call fails with `credentials_failed` naming the keyring.
- It is asked once per KMS call, with the purpose of the call, so it can hand out narrower keys per purpose, or refuse a purpose (a `release` it doesn't expect).

**Example:**

```ts
/**
 * The credentials callback of the `teams` keyring: the app's AWS key, and
 * the team's own key ARN for new wraps. The component never uses `keyArn`
 * to unwrap: it pins the ARN stored with the group.
 */
export const teamCredentials = internalQuery({
  args: credentialsArgs,
  handler: async (_ctx, args): Promise<Credentials | null> => {
    const accessKeyId = process.env.EXAMPLE_AWS_ACCESS_KEY_ID;
    const secretAccessKey = process.env.EXAMPLE_AWS_SECRET_ACCESS_KEY;
    if (!accessKeyId || !secretAccessKey) return null;
    const keyArn =
      args.tenant === undefined ? undefined : TEAM_KEYS[args.tenant];
    return {
      accessKeyId,
      secretAccessKey,
      ...(keyArn === undefined ? {} : { keyArn }),
    };
  },
});
```

**See also:** [AWS KMS](../aws-kms.md#the-credentials-callback).

## `awsEnvCredentials`

```ts
export function awsEnvCredentials(names: AwsEnvCredentialNames) {
```

Builds a credentials callback, an internal query, that reads one AWS access key from your deployment's environment variables, by their names. Export it from a module and declare `credentials: { query: internal.<module>.<name> }`.

**Parameters:**

- `names` ([`AwsEnvCredentialNames`](#awsenvcredentialnames)), required:
  - `accessKeyId` (`string`), required. The variable holding the access key id.
  - `secretAccessKey` (`string`), required. The variable holding the secret access key.
  - `sessionToken` (`string`), optional. The variable holding a session token, for temporary credentials.

**Returns:** an internal query to export, for a keyring's `credentials`.

**Behaviour:**

- Either key variable unset (missing or empty) answers `null`: this deployment has no AWS key, and the call fails with `credentials_failed`. An unset `sessionToken` variable is left out.
- It returns no `keyArn`: one key serves every tenant. Write your own callback for per-tenant keys.
- The variables are read on each call, so a changed key applies from the next call.

**Example:**

```ts
/**
 * The only place an AWS key is read. The component calls it for each KMS
 * call (with the keyring, the tenant, the purpose and the key ARN), uses the
 * answer in memory and keeps nothing. It reads the variables by name, so the
 * key lives in the deployment's environment, never in code; with either one
 * unset it answers `null` and the component refuses the call with
 * `credentials_failed`.
 */
export const aws = awsEnvCredentials({
  accessKeyId: "EXAMPLE_AWS_ACCESS_KEY_ID",
  secretAccessKey: "EXAMPLE_AWS_SECRET_ACCESS_KEY",
  sessionToken: "EXAMPLE_AWS_SESSION_TOKEN",
});
```

## `AwsEnvCredentialNames`

```ts
export type AwsEnvCredentialNames = {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
};
```

The names of the environment variables `awsEnvCredentials` reads: names, never values.

## `credentialsArgs`

```ts
export const credentialsArgs = {
  keyring: v.string(),
  tenant: v.optional(v.string()),
  purpose: vPurpose,
  keyArn: v.string(),
};
```

The argument validators of a credentials callback: `internalQuery({ args: credentialsArgs, handler })`, or an `internalAction`.

## `Credentials`

```ts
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
```

What the callback returns for one call.

**Fields:**

- `accessKeyId` (`string`), required. An AWS access key id.
- `secretAccessKey` (`string`), required. Its secret.
- `sessionToken` (`string`), optional. For temporary credentials. Return fresh ones for each call.
- `keyArn` (`string`), optional. The tenant's own KMS key, for new groups, KEK rotation and moves: crypto-shredding a tenant is then scheduling its key's deletion. Never used to unwrap: every unwrap is pinned to the ARN stored with the group, so a changed `keyArn` never breaks old groups. It must be a key ARN, never an alias ARN.

**Errors:**

- `credentials_failed`: the callback threw, returned `null`, or returned no usable access key id and secret.
- `invalid_argument`: `keyArn` is not a KMS key ARN.

## `Purpose`

```ts
/** Why the component is asking for AWS credentials. */
export type Purpose =
  | "generate"
  | "unwrap"
  | "wrap"
  | "rewrap"
  | "release"
  | "check";
```

Why the component is asking for AWS keys: `generate` (a new group's data key), `unwrap` (a read or a put), `wrap` (a move or a re-wrap by `Encrypt`), `rewrap` (KEK rotation by `ReEncrypt`), `release` (`releaseKey`) and `check` (`check`).
