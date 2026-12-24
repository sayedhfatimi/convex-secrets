<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/sayedhfatimi/convex-secrets/main/docs/brand/convex-secrets.on-dark.svg">
    <img alt="convex-secrets, a Valeon project" src="https://raw.githubusercontent.com/sayedhfatimi/convex-secrets/main/docs/brand/convex-secrets.svg" width="440">
  </picture>
</p>

<p align="center"><strong>Secrets for Convex, any key.</strong></p>

<p align="center"><a href="https://www.convex.dev/components/sayedhfatimi/convex-secrets"><img alt="Convex Component" src="https://www.convex.dev/components/badge/sayedhfatimi/convex-secrets"></a> <a href="https://www.npmjs.com/package/@sayedhfatimi/convex-secrets"><img alt="npm" src="https://img.shields.io/npm/v/@sayedhfatimi/convex-secrets?logo=npm&label=npm&color=cb3837"></a></p>

# @sayedhfatimi/convex-secrets

<!-- START: Include on https://convex.dev/components -->

**[Docs](https://convex-secrets.dev)** · **[API reference](https://convex-secrets.dev/reference/)** · **[npm](https://www.npmjs.com/package/@sayedhfatimi/convex-secrets)** · **[Changelog](https://github.com/sayedhfatimi/convex-secrets/blob/main/CHANGELOG.md)**

A [Convex](https://convex.dev) component that stores your app's secrets encrypted: users' API keys, exchange keys a bot trades with, an author's app password, a provider key your backend calls with. Each secret is encrypted with AES-256-GCM under its group's data key, and each data key is wrapped by a key-encryption key that **AWS KMS** or **your deployment's environment** holds. **It stores and encrypts secrets your app must read back. It is not a secret manager** (AWS Secrets Manager, Vault, Doppler: the value lives in Convex, the key service only wraps keys), **and not for tokens your app issues and only verifies** (hash those instead).

## Why convex-secrets

- **Two key holders, one format.** An env keyring keeps its keys in one environment variable, for secrets read at query time and for deployments with no cloud account; a KMS keyring keeps its key in AWS, where an IAM policy decides who can unwrap and CloudTrail records each use. A deployment can use both, and move a group from one to the other without touching its values.
- **Every ciphertext bound to where it belongs.** A value is bound to its tenant, group and name, and a wrapped data key to its tenant, group, keyring and key version, so a ciphertext copied into another row fails to decrypt instead of opening as the wrong secret.
- **No silent fallback.** A KMS keyring's secret read from a query or a mutation is an error at the call, never something quietly different, and no env key ever stands in for a KMS key.
- **Rotation without downtime.** Rotate a keyring's key-encryption key as a paged, resumable job; give one group a new data key in one step; move groups between keyrings.
- **Releasing a key, on purpose.** A keyring declared `releasable` can hand a group's data key to a worker you trust outside Convex, recorded every time, and `@sayedhfatimi/convex-secrets/envelope` opens the group's values there with no Convex dependency.
- **A readiness check** that runs a round trip through each keyring and, when AWS refuses, lists the likely fixes in order rather than guessing one.
- **Tenants, events and typed errors**: an optional tenant on every call, a record of every change and release, and errors that name where, never a value.

Status: the env keyring is complete and tested. The AWS KMS keyring is supported, live-tested against AWS KMS on 2026-12-24 from a deployed component. Not proven live, among others: moves across AWS accounts, not tested across accounts (the same code as a move within one, with a second callback); and KEK rotation across regions or accounts, throttling, Multi-Region keys and per-tenant keys, which are unit-tested against a fake KMS ([Verified live, and what is not yet](docs/verified-live.md)).

The component runs in Convex's default runtime: KMS calls are `fetch` signed with SigV4 by [aws4fetch](https://github.com/mhart/aws4fetch), with no AWS SDK and no Node actions, on Convex Cloud or self-hosted.

## Install

```sh
bun add @sayedhfatimi/convex-secrets
# or: npm install @sayedhfatimi/convex-secrets
```

Requires `convex` `^1.51.1`. Mount the component in `convex/convex.config.ts`, passing it the `SECRETS_KEKS` variable as a reference, never a literal:

<!-- sample: condensed -->
```ts
import { defineApp } from "convex/server";
import { v } from "convex/values";
import secrets from "@sayedhfatimi/convex-secrets/convex.config.js";

const app = defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } });
app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } });

export default app;
```

Then make an env keyring's key, straight into the deployment's environment (piped, so the key is never on screen or in a process's arguments), and run the readiness check ([Get started](docs/get-started/README.md#make-a-key)):

```sh
printf 'app:1:%s' "$(openssl rand -base64 32)" | npx convex env set SECRETS_KEKS
```

## Example

`convex/secrets.ts` declares the keyrings. A KMS keyring names a credentials callback that returns AWS keys per call; no credential is in the declaration:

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

```ts
export const aws = awsEnvCredentials({
  accessKeyId: "EXAMPLE_AWS_ACCESS_KEY_ID",
  secretAccessKey: "EXAMPLE_AWS_SECRET_ACCESS_KEY",
  sessionToken: "EXAMPLE_AWS_SESSION_TOKEN",
});
```

Each user's keys are one group, named from `ctx.auth`, never from an argument. Saving a key, listing keys by hint, and using a key on the server:

```ts
export const saveApiKey = action({
  args: { service: vService, apiKey: v.string() },
  returns: v.null(),
  handler: async (ctx, { service, apiKey }): Promise<null> => {
    const group = await myGroup(ctx);
    await secretsFor().put(ctx, {
      group,
      name: service,
      value: credential(apiKey, "an API key"),
      hint: "last4",
      keyring: "users",
    });
    return null;
  },
});
```

```ts
export const listApiKeys = query({
  args: {},
  returns: v.array(
    v.object({
      service: v.string(),
      hint: v.optional(v.string()),
      updatedAt: v.number(),
    }),
  ),
  handler: async (ctx) => {
    const group = await myGroup(ctx);
    const keys = await secretsFor().list(ctx, { group });
    return keys.map((k) => ({
      service: k.name,
      ...(k.hint === undefined ? {} : { hint: k.hint }),
      updatedAt: k.updatedAt,
    }));
  },
});
```

```ts
export const useApiKey = action({
  args: { service: vService },
  returns: v.object({ ok: v.boolean() }),
  handler: async (ctx, { service }): Promise<{ ok: boolean }> => {
    const group = await myGroup(ctx);
    const apiKey = await secretsFor().getOrThrow(ctx, { group, name: service });
    const res = await fetch(SERVICES[service], {
      headers: { authorization: `Bearer ${apiKey}` },
    });
    return { ok: res.ok };
  },
});
```

No sample returns a value to a client.

## Documentation

The documentation is at [convex-secrets.dev](https://convex-secrets.dev), built from [`docs/`](docs/) at each release.

- [Get started](docs/get-started/README.md): install, mount, keys, the client, a first secret and the check.
- [Keyrings](docs/keyrings.md), [Env keys](docs/env-keys.md) and [AWS KMS](docs/aws-kms.md), with the key policy and a least-privilege IAM policy.
- [Reads and writes](docs/reads-and-writes.md): which runtime can do what, and why.
- [Releasing keys](docs/releasing-keys.md), [Rotation](docs/rotation.md), [Check](docs/check.md), [Errors](docs/errors.md), [Events](docs/events.md) and [Tenants](docs/tenants.md).
- [Security](docs/security.md): what this protects against, and what it doesn't.
- [API reference](docs/reference/README.md): every public method, option and type.
- [All pages](docs/README.md).

<!-- END: Include on https://convex.dev/components -->

## Credits

The ideas of row binding by associated data, versioned env key-encryption keys, a standalone `/envelope` export for code outside Convex, and an honest security page are taken from [`convex-secret-store`](https://www.npmjs.com/package/convex-secret-store), which covers the env-key half well. convex-secrets adds an AWS KMS key holder behind a port, an optional tenant on every call, releasing keys to workers, and the conventions of its sibling components: [convex-email](https://github.com/sayedhfatimi/convex-email), [convex-objects](https://github.com/sayedhfatimi/convex-objects) and [convex-fleet](https://github.com/sayedhfatimi/convex-fleet).

## Licence

Apache-2.0.
