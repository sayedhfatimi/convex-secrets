# Testing

The test helper, imported from `@sayedhfatimi/convex-secrets/test`, for tests that use [`convex-test`](https://www.npmjs.com/package/convex-test): it registers the component and gives you an in-memory AWS KMS, so a KMS keyring's code runs end to end with no AWS account. The export points at the package's TypeScript source, which uses `import.meta.glob`, so run it under Vitest or another bundler that supports that.

## `register`

```ts
export function register(
  t: TestConvex<SchemaDefinition<GenericSchema, boolean>>,
  name: string = "secrets",
) {
```

Registers the component in a `convex-test` instance. It needs no Convex `ctx`; call it once per test instance.

**Parameters:**

- `t` (`TestConvex<SchemaDefinition<GenericSchema, boolean>>`), required. The test instance, from calling `convexTest`.
- `name` (`string`), default `"secrets"`. The name the component is mounted under; it must be the one your `convex.config.ts` uses.

**Returns:** a `ComponentApi`, to pass to `new Secrets` or to call through `ctx.runQuery`.

**Behaviour:**

- The component reads `SECRETS_KEKS` from `process.env` in tests: set it with `vi.stubEnv("SECRETS_KEKS", "app:1:<base64 of 32 random bytes>")`, made per test with `crypto.getRandomValues`, never a key from a file.
- KEK rotation pages run on the scheduler: drain them with `vi.useFakeTimers()` and `await t.finishAllScheduledFunctions(vi.runAllTimers)`.

**Example:**

<!-- sample: condensed -->
```ts
/// <reference types="vite/client" />
import {
  createFakeKms,
  fakeKmsProvider,
  register,
  registerProvider,
  resetProviders,
} from "@sayedhfatimi/convex-secrets/test";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { api } from "./_generated/api";

const modules = import.meta.glob(["./**/*.*s", "!./**/*.test.ts"]);
const KEY =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const kek = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", `app:1:${kek()}`);
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", KEY);
  registerProvider("aws-kms", fakeKmsProvider(createFakeKms({ keys: [KEY] })));
});

afterEach(() => {
  resetProviders();
  vi.unstubAllEnvs();
});

test("a saved key is listed by its hint, never its value", async () => {
  const t = convexTest(undefined, modules);
  register(t);
  const alice = t.withIdentity({ subject: "alice" });
  await alice.action(api.usage.saveApiKey, {
    service: "openai",
    apiKey: "sk-test-0123456789",
  });
  expect(await alice.query(api.usage.listApiKeys, {})).toMatchObject([
    { service: "openai", hint: "••••6789" },
  ]);
});
```

## `default`

```ts
export default { register, schema, modules };
```

The default export of `@sayedhfatimi/convex-secrets/test`: `register`, and the component's `schema` and `modules` for calling `t.registerComponent` yourself.

## `createFakeKms`

```ts
export function createFakeKms(options: FakeKmsOptions = {}): FakeKms {
```

An in-memory AWS KMS that answers KMS's JSON API as a `fetch` function, so the real KMS provider (signing, error classification, retries) runs against it.

**Parameters:**

- `options` ([`FakeKmsOptions`](#fakekmsoptions)), default `{}`. Its keys and the refusals to switch on.

**Returns:** a [`FakeKms`](#fakekms).

**Behaviour:**

- It models keys by ARN with aliases resolved, ciphertext blobs bound to their key and encryption context (compared order-insensitively and case-sensitively, as KMS does), `IncorrectKeyException` when a pinned key didn't wrap the blob, disabled keys and keys pending deletion, and a request signed for one region not finding another region's key.
- It checks that a request is SigV4-shaped for `kms`, not its signature: any access key works.

## `FakeKmsOptions`

```ts
export type FakeKmsOptions = {
  /** Key ARNs that exist from the start (`createKey` adds more). */
  keys?: string[];
  /** Operations refused with `AccessDeniedException`, as a missing allow would. */
  accessDenied?: Partial<Record<KmsOp, true>>;
  /** Operations whose first call is refused with `ThrottlingException`. */
  throttleOnce?: KmsOp[];
  /** Keys that are disabled from the start. */
  disabledKeys?: string[];
  /**
   * An IAM policy naming the alias ARN as `Resource`: it covers the alias,
   * not the key, so every operation is refused as the key's `Resource`.
   */
  aliasPolicy?: boolean;
  /**
   * Fields DescribeKey answers with in place of the key's own: a key of
   * another usage or spec, or a state the fake doesn't model (e.g.
   * `PendingImport`).
   */
  describeKey?: { KeyState?: string; KeyUsage?: string; KeySpec?: string };
};
```

What a fake KMS starts with: its keys, operations refused with `AccessDeniedException` (as a missing allow would), operations throttled once, disabled keys, an IAM policy naming an alias ARN, and DescribeKey answers.

## `FakeKms`

```ts
export type FakeKms = {
  /** KMS's JSON API: hand it to the provider (or serve it over HTTP). */
  fetch: typeof fetch;
  /** Every request, in order. */
  readonly calls: FakeKmsCall[];
  /** Adds a key (a new ARN in `us-east-1`, account 111122223333, when none is given). */
  createKey(arn?: string): string;
  /** Points `alias/<name>` (or `<name>` given with the prefix) at a key. */
  createAlias(alias: string, keyArn: string): void;
  disableKey(arn: string): void;
  enableKey(arn: string): void;
  scheduleKeyDeletion(arn: string): void;
};
```

A fake KMS: its `fetch`, every request it received in `calls`, and methods to add keys and aliases and to disable, enable or schedule a key's deletion mid-test.

## `FakeKmsCall`

```ts
/** One request the fake received, refused or not. */
export type FakeKmsCall = {
  op: string;
  /** `KeyId`, else `DestinationKeyId`, as the request named it. */
  keyId?: string;
  /** `EncryptionContext`, else `DestinationEncryptionContext`. */
  context?: Record<string, string>;
};
```

One request the fake received, refused or not: the operation, the key it named and its encryption context. Use it to assert what reached KMS, and that no value did.

## `fakeKmsProvider`

```ts
export function fakeKmsProvider(
  fake: FakeKms,
  opts: { random?: () => number } = {},
): KekProvider {
```

The KMS provider answering from `fake`: register it with `registerProvider("aws-kms", fakeKmsProvider(fake))`.

**Parameters:**

- `fake` ([`FakeKms`](#fakekms)), required. The fake to answer from.
- `opts` (`{ random?: () => number }`), default `{}`. The retry jitter source, for tests of retries.

**Returns:** a provider for `registerProvider`.

## `registerProvider`

```ts
export function registerProvider(
  kind: KeyringKind,
  provider: KekProvider,
): void {
```

Replaces a keyring kind's provider for the component modules `register` loaded. It is a test hook, not a config option.

**Parameters:**

- `kind` ([`KeyringKind`](types.md#keyringkind)), required. `"aws-kms"` for the fake KMS.
- `provider` (`KekProvider`), required. What `fakeKmsProvider` returned.

## `resetProviders`

```ts
export function resetProviders(): void {
```

Drops every provider `registerProvider` set, restoring the built-in ones. Call it in `afterEach`.
