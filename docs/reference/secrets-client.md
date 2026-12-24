# Secrets client

The `Secrets` class, its two public fields and its options. You construct it with the component's `ComponentApi` and your keyrings, and call every method on it. The constructor checks the options and throws on a mistake, so a bad declaration fails at the call that builds the client, never later in a job.

## `Secrets`

```ts
new (component: ComponentApi, options: SecretsOptions): Secrets;
```

Builds the client. It needs no Convex `ctx`, and calls nothing: it only checks the options. Build it at module level, or on each call inside a handler when a keyring's settings come from environment variables you want to change without a redeploy (as the example app does).

**Parameters:**

- `component` ([`ComponentApi`](mounting.md#componentapi)), required. `components.secrets` from your app's `./_generated/api`, or whatever name you mounted it under.
- `options` ([`SecretsOptions`](#secretsoptions)), required. Your keyrings, and test endpoints for tests.

**Returns:** a `Secrets`.

**Errors:**

- `invalid_argument`: the options are not valid: no keyring, a keyring name that isn't 1 to 32 lower-case letters, digits and hyphens starting with a letter, a `kek` that is neither `"env"` nor `"aws-kms"`, a `keyId` that isn't a key ARN (an alias ARN or a bare key id included), `credentials` without exactly one of `query` or `action`, a fixed `context` that breaks its rules, or a `testEndpoints` entry for an undeclared or env keyring or a public URL. The message names the keyring, never a value.

**Behaviour:**

- Each call passes the keyrings (with each credentials handle as a function handle string) to the component, which records the config by its hash. A scheduled rotation page reads the config it was started under, so a client built per call with different settings is safe: each call uses its own.
- No credential is in the options: a KMS keyring names a callback, which the component calls when it needs AWS keys.

**Example:**

```ts
export function secretsFor(): Secrets {
  const keyrings: Record<string, KeyringDecl> = { app: { kek: "env" } };
  const keyId = process.env.EXAMPLE_KMS_KEY_ID;
  if (keyId) {
    keyrings.users = {
      kek: "aws-kms",
      keyId,
      credentials: { query: internal.credentials.aws },
      releasable: true,
    };
  }
  return new Secrets(components.secrets, {
    keyrings,
  });
}
```

**See also:** [Keyrings](../keyrings.md), [Get started](../get-started/README.md).

## `component`

The `ComponentApi` passed to the constructor, as given. Public so code holding the client can reach it; calling its functions directly is not a supported API.

## `options`

The `SecretsOptions` passed to the constructor, as given.

## `SecretsOptions`

```ts
export type SecretsOptions = {
  keyrings: Record<KeyringName, KeyringDecl>;
  /** Per KMS keyring, a local endpoint to send KMS calls to instead of AWS (tests only). */
  testEndpoints?: Record<KeyringName, string>;
};
```

What `new Secrets` takes. Its two fields are described under [`options.keyrings`](#optionskeyrings) and [`options.testEndpoints`](#optionstestendpoints).

## `options.keyrings`

```ts
keyrings: Record<KeyringName, KeyringDecl>;
```

Your keyrings, by name, each a [`KeyringDecl`](#keyringdecl). A keyring is a key-encryption key holder plus its rules; every group is created under one of them. Declare every keyring that holds a group, including one you are moving groups away from: a group under a keyring the options don't declare can't be read.

A keyring's name is 1 to 32 lower-case letters, digits and hyphens, starting with a letter. **It is permanent**: it is bound into every wrapped data key's associated data and every KMS encryption context, so renaming a keyring means moving its groups to a new one ([Rotation](../rotation.md#moving-a-group-to-another-keyring)).

**See also:** [Keyrings](../keyrings.md).

## `KeyringDecl`

```ts
/** One keyring as the app declares it. */
export type KeyringDecl =
  | { kek: "env"; releasable?: boolean }
  | {
      kek: "aws-kms";
      /**
       * A key ARN, `arn:aws:kms:<region>:<12 digits>:key/<id or mrk-id>`, in
       * the `aws` partition. Alias ARNs and bare ids are refused.
       */
      keyId: string;
      credentials: CredentialsHandle;
      /**
       * Fixed entries added to every encryption context. Keys are printable
       * ASCII not starting with `$`, `_` or `cs:` in any letter case (they are
       * stored as Convex field names, and `cs:` is the component's own), and no
       * two may differ only by case (IAM matches context key names
       * case-insensitively); at most 8 entries, each key and value at most 128
       * characters.
       */
      context?: Record<string, string>;
      releasable?: boolean;
    };
```

One keyring as the app declares it.

**Fields:**

- `kek` (`"env" | "aws-kms"`), required. Who holds the key-encryption key: `"env"` for keys in the `SECRETS_KEKS` variable, `"aws-kms"` for a KMS key.
- `releasable` (`boolean`), default `false`. Whether `releaseKey` may hand a group's data key to your app. Off unless declared, so a release is visible in review.
- `keyId` (`string`), required by the signature. KMS keyrings only: the key ARN (`arn:aws:kms:<region>:<account>:key/<id>`, or a multi-Region `mrk-` id) that new groups' data keys are made under. An alias ARN and a bare key id are refused: the component pins the ARN KMS answers with, and an IAM policy must name the key ARN anyway.
- `credentials` ([`CredentialsHandle`](hooks.md#credentialshandle)), required by the signature. KMS keyrings only: your callback returning AWS keys for one call.
- `context` (`Record<string, string>`), optional. KMS keyrings only: fixed entries added to every encryption context, ids only, at most 8, each key and value at most 128 characters; keys may not start with `$`, `_` or `cs:` in any letter case, and no two may differ only by case, since IAM matches context key names case-insensitively. Keep the values stable for the life of the data: a group wrapped under one context can't be unwrapped under another.

**See also:** [Env keys](../env-keys.md), [AWS KMS](../aws-kms.md), [Releasing keys](../releasing-keys.md).

## `options.testEndpoints`

```ts
testEndpoints?: Record<KeyringName, string>;
```

For tests against a fake KMS served over HTTP: per KMS keyring, by name, a local endpoint that receives that keyring's KMS calls instead of AWS. Your real credentials callback still runs, and its keys sign the calls.

Each endpoint is an `http://` URL to a private IP address or a single-label host (`http://fake-kms:4000`). A public host is refused, so real keys can't be sent somewhere public by mistake. Only a declared KMS keyring may have one. Leave the option out everywhere but tests.

**Errors:**

- `invalid_argument`: an entry for an undeclared keyring or an env keyring, or a URL the rule above refuses.
