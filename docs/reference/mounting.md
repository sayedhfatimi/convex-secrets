# Mounting

How the component is mounted in your app, and the type of the handle you get back. Mounting is one `app.use` call in `convex/convex.config.ts`, which also passes the component its one environment variable.

## `convex.config`

```ts
const component = defineComponent("secrets", {
  env: { SECRETS_KEKS: v.optional(v.string()) },
});

export default component;
```

The default export of `@sayedhfatimi/convex-secrets/convex.config` (also `@sayedhfatimi/convex-secrets/convex.config.js`): the component definition you pass to `app.use`. It declares one optional environment variable, `SECRETS_KEKS`, the env keyrings' key-encryption keys.

**Behaviour:**

- The app declares the variable too, optional, and passes it on as a reference: `defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } })`, then `app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } })`. Reading `app.env.SECRETS_KEKS` throws when the app doesn't declare it.
- Never pass a literal, or `process.env.SECRETS_KEKS` read in `convex.config.ts`: either is baked into the pushed config, key material included. A reference is resolved by the deployment, from its own environment.
- An app whose keyrings are all KMS can leave the variable unset. An env keyring whose keys are missing fails at first use, and in `check()`, with `key_unavailable` naming `SECRETS_KEKS`.

**Example:**

```ts
// The app declares the variable too, and binds it rather than passing a
// literal. Optional on both sides: an app with only KMS keyrings leaves it unset.
const app = defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } });
app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } });
```

**See also:** [Get started](../get-started/README.md), [Env keys](../env-keys.md).

## `ComponentApi`

The type of `components.secrets` in your app's `./_generated/api`, exported from `@sayedhfatimi/convex-secrets/_generated/component.js`. It is the first argument of [`new Secrets`](secrets-client.md#secrets). Its functions are internal to the component: call them through `Secrets`, never directly.
