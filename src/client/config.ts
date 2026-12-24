// Follows convex-fleet 0.6.0 (src/client/index.ts, `handleRef` and
// `Fleet.config`), same author, Apache-2.0.
import { createFunctionHandle } from "convex/server";
import type {
  CredentialsHandle,
  SecretsOptions,
} from "../shared/convexTypes.js";
import { deepFreeze } from "../shared/freeze.js";
import { canonical, sha256Hex } from "../shared/hash.js";
import type {
  HandleRef,
  KeyringConfig,
  KeyringName,
  SecretsConfig,
} from "../shared/types.js";

/** A credentials handle as the component stores it: its kind and handle string. */
async function handleRef(ref: CredentialsHandle): Promise<HandleRef> {
  if (ref.query !== undefined) {
    return { kind: "query", handle: await createFunctionHandle(ref.query) };
  }
  return { kind: "action", handle: await createFunctionHandle(ref.action) };
}

/**
 * The config the component records, and its hash: the app's options with
 * each credentials handle as `{ kind, handle }`, and the SHA-256 of their
 * canonical JSON (keys sorted, `undefined` dropped), so equal declarations
 * hash equally and a handle's kind is part of the hash. It never carries a
 * credential. Handles are created on each call: they need a live function
 * context. Private to the client: methods pass `{ config, hash }` on.
 */
export async function buildConfig(
  options: SecretsOptions,
): Promise<{ config: SecretsConfig; hash: string }> {
  const keyrings: Record<KeyringName, KeyringConfig> = {};
  for (const [name, decl] of Object.entries(options.keyrings)) {
    // A keyring with a credentials handle gets it as a string; every other
    // field is copied as declared (`validateOptions` checked them).
    const { credentials, ...rest } = decl as typeof decl & {
      credentials?: CredentialsHandle;
    };
    keyrings[name] = (
      credentials === undefined
        ? rest
        : { ...rest, credentials: await handleRef(credentials) }
    ) as KeyringConfig;
  }
  const built: SecretsConfig = { keyrings };
  if (options.testEndpoints !== undefined) {
    built.testEndpoints = { ...options.testEndpoints };
  }
  // A round trip through JSON drops `undefined` inside the declarations too.
  const config = JSON.parse(canonical(built)) as SecretsConfig;
  const hash = await sha256Hex(canonical(config));
  return deepFreeze({ config, hash });
}
