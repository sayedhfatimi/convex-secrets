// The registry pattern is ported from convex-fleet 0.6.0
// (src/providers/registry.ts), same author, Apache-2.0; keyed here by
// keyring kind.
import type { KeyringKind } from "../shared/types.js";
import { kmsProvider } from "./aws-kms/index.js";
import { envProvider } from "./env/index.js";
import type { KekProvider } from "./types.js";

/** Built-in providers, one per keyring kind. */
const builtIn: Record<KeyringKind, KekProvider> = {
  env: envProvider,
  "aws-kms": kmsProvider,
};

const registered = new Map<KeyringKind, KekProvider>();

/**
 * Replaces a kind's provider (tests and consumers plug the fake in here). It
 * is not a config option.
 */
export function registerProvider(
  kind: KeyringKind,
  provider: KekProvider,
): void {
  registered.set(kind, provider);
}

/** Drops every provider `registerProvider` set, restoring the built-in ones. */
export function resetProviders(): void {
  registered.clear();
}

/** The provider serving `kind`: a registered one, else the built-in one. */
export function providerFor(kind: KeyringKind): KekProvider {
  const provider = registered.get(kind) ?? builtIn[kind];
  if (!provider) throw new Error(`no ${kind} provider registered`);
  return provider;
}
