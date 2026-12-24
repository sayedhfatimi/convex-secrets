# API reference

The exact contract of `@sayedhfatimi/convex-secrets`: the `Secrets` client class you construct in your Convex app, its options, the component definition you mount in `convex.config.ts`, the `./envelope` entry for code outside Convex, and the test helper. Every public method, option, type and function has one entry with its signature, the `ctx` it needs, its parameters, what it returns and what it throws.

## What is public

The public API is whatever the `exports` map in `package.json` exposes:

- `@sayedhfatimi/convex-secrets`: the `Secrets` class, `SecretsOptions`, `KeyringDecl` and the other exported types, `SecretsError`, `awsEnvCredentials` and the argument validator `credentialsArgs`.
- `@sayedhfatimi/convex-secrets/envelope`: `openSealed`, `openValue`, `sealValue`, `FORMAT_VERSION`, `SecretsError` and the types they take. It imports nothing from `convex`, so a worker outside Convex can use it.
- `@sayedhfatimi/convex-secrets/convex.config` (also importable as `@sayedhfatimi/convex-secrets/convex.config.js`): the default export you pass to `app.use`.
- `@sayedhfatimi/convex-secrets/_generated/component.js`: the `ComponentApi` type, which is what `new Secrets(...)` takes as its first argument.
- `@sayedhfatimi/convex-secrets/test`: `register` and a default export carrying `register`, `schema` and `modules`, for tests that use `convex-test`, and the fake KMS: `createFakeKms`, `fakeKmsProvider`, `registerProvider`, `resetProviders` and their types.

Calling `components.secrets.*` directly is not a supported API. The component's own functions are internal and can change in any release; go through the `Secrets` class.

## Which context each method takes

Each method of `Secrets` takes a Convex `ctx` as its first argument. What the method needs decides which:

- a method that makes a data key (`createGroup`, `rotateGroup`) or may call KMS (`releaseKey`, `moveGroup`, `check`) needs an action `ctx`, because KMS is a network call and a data key is made only from the system's randomness, which only actions get ([Reads and writes](../reads-and-writes.md));
- a method that writes (`put`, `delete`, `deleteGroup`, `rotateKek`, `pruneEvents`) accepts a mutation or action `ctx`;
- a method that only reads accepts any `ctx`.

`get`, `getOrThrow` and `put` can't know a group's keyring from their types: given a query's or mutation's `ctx`, a group on a KMS keyring throws [`wrong_context`](types.md#errorcode) at the call. A `put` from a mutation also needs the group to exist already.

| Method        | Context it accepts        |
| ------------- | ------------------------- |
| `createGroup` | action only               |
| `put`         | mutation or action        |
| `get`         | query, mutation or action |
| `getOrThrow`  | query, mutation or action |
| `list`        | query, mutation or action |
| `delete`      | mutation or action        |
| `deleteGroup` | mutation or action        |
| `releaseKey`  | action only               |
| `sealed`      | query, mutation or action |
| `rotateKek`   | mutation or action        |
| `rotateGroup` | action only               |
| `moveGroup`   | action only               |
| `job`         | query, mutation or action |
| `check`       | action only               |
| `events`      | query, mutation or action |
| `pruneEvents` | mutation or action        |

The `ctx` types in the signatures (`QueryCtx`, `MutationCtx` and `ActionCtx`) are not exported by the package. They are your app's own, from `./_generated/server`.

## Conventions

- A secret is named by `{ tenant?, group, name }` ([`SecretRef`](types.md#secretref)) and a group by `{ tenant?, group }` ([`GroupRef`](types.md#groupref)). Leave `tenant` out in a single-tenant app.
- Your app decides the tenant and the group, from `ctx.auth` or its own tables, never from a client's arguments: the component can't see `ctx.auth`.
- Times (`createdAt`, `updatedAt`, an event's `at`, a job's `startedAt`) are numbers of epoch milliseconds.
- Keys and ciphertexts crossing the API are standard base64 strings.
- The component throws [`SecretsError`](types.md#secretserror) for everything an app might handle; its `code` says which ([`ErrorCode`](types.md#errorcode)). Each entry lists the codes it throws. No message carries a value, a key or a credential; messages name the tenant, group, secret name and keyring, which are your data.

## Entry format

Each entry is a heading with the bare public name, such as `put`, `options.keyrings` or `SealedGroup`, followed by these parts, in this order, leaving out the ones that do not apply:

1. The signature, as you would call it.
2. The context it needs.
3. Parameters: one bullet per parameter with its type, and whether it is required, optional or what it defaults to. Nested fields are indented bullets.
4. What it returns.
5. Errors: what it throws and when.
6. Behaviour notes, only where the code shows it.
7. An example, where one helps.
8. See also: the topic page that explains when to use it.

## Index

- [Secrets client](secrets-client.md): the `Secrets` constructor, `component`, `options`, `options.keyrings`, `options.testEndpoints`, `SecretsOptions` and `KeyringDecl`.
- [Mounting](mounting.md): `convex.config` and the `ComponentApi` type.
- [Groups and secrets](secrets.md): `createGroup`, `put`, `get`, `getOrThrow`, `list`, `delete` and `deleteGroup`.
- [Releasing keys](release.md): `releaseKey` and `sealed`.
- [Rotation](rotation.md): `rotateKek`, `job`, `rotateGroup` and `moveGroup`.
- [Check and events](check-and-events.md): `check`, `events` and `pruneEvents`.
- [The credentials callback](hooks.md): the `CredentialsHandle`, `awsEnvCredentials`, `credentialsArgs` and the credentials types.
- [Envelope](envelope.md): `openSealed`, `openValue`, `sealValue` and `FORMAT_VERSION`, from `@sayedhfatimi/convex-secrets/envelope`.
- [Types](types.md): every other exported type, and `SecretsError`.
- [Testing](testing.md): `register`, the default export, and the fake KMS of `@sayedhfatimi/convex-secrets/test`.
