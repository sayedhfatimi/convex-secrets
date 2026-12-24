import { type KeyringDecl, Secrets } from "../../src/client/index.js";
import { components, internal } from "./_generated/api";

/**
 * The app's handle on its secrets, built on each call (inside a handler),
 * so a changed environment variable applies from the next call, without a
 * redeploy. Two keyrings:
 *
 * - `app`: an env keyring, its KEKs in `SECRETS_KEKS` (bound to the
 *   component in `convex.config.ts`). Its groups can be read and written
 *   from queries and mutations too.
 * - `users`: an AWS KMS keyring for users' API keys, its key ARN in
 *   `EXAMPLE_KMS_KEY_ID` and its AWS key read by `credentials.ts`. A
 *   changed key id applies to new groups (and to `rotateKek`); existing
 *   groups keep reading with the ARN stored with them. `releasable`, so a
 *   user's key can go to the worker in `usage.ts`. Declared only when
 *   `EXAMPLE_KMS_KEY_ID` is set: a deployment without it has the `app`
 *   keyring alone, and a call naming `users` is refused as undeclared.
 */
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
    // sample: omit start
    // This repo's backend probes only: the `users` keyring's KMS calls go to
    // a fake KMS on the job's network. Unset everywhere else.
    testEndpoints:
      keyId && process.env.EXAMPLE_KMS_ENDPOINT
        ? { users: process.env.EXAMPLE_KMS_ENDPOINT }
        : undefined,
    // sample: omit end
  });
}
