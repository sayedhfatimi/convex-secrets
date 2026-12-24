import type {
  CheckReport,
  Credentials,
  KekBinding,
  KekRef,
  KeyringConfig,
  Purpose,
} from "../shared/types.js";

export type { KekBinding };

/**
 * The KEK-provider port: everything that holds a key-encryption key (the
 * env provider, AWS KMS, the fake KMS) sits behind this. The component asks
 * the provider, never tests a keyring kind itself.
 */

/** A wrapped DEK and what wrapped it (`kek`: an env KEK version or the KMS key ARN). */
export type WrappedDek = { wrappedDek: string; kek: KekRef };

/** What a provider call gets: the keyring's recorded config and the runtime seams. */
export type ProviderContext = {
  keyring: string;
  /** The keyring as the component recorded it (credentials as a handle string). */
  decl: KeyringConfig;
  /** AWS credentials for one call, asked about the KMS key ARN `key`. */
  credentials?: (
    purpose: Purpose,
    key: string,
    tenant?: string,
  ) => Promise<Credentials>;
  fetch?: typeof fetch;
  /** A test endpoint replacing the provider's own host. */
  endpoint?: string;
  now(): number;
  sleep(ms: number): Promise<void>;
  /** The component's `SECRETS_KEKS`, read inside the handler. */
  keks?(): string | undefined;
};

export interface KekProvider {
  /** Whether its operations may run in a query or mutation (env true; KMS false: actions only). */
  inTransaction: boolean;
  /** A new DEK and its wrapping. Actions only: a DEK is never generated in a transaction. */
  generate(
    pc: ProviderContext,
    b: KekBinding,
  ): Promise<{ dek: Uint8Array } & WrappedDek>;
  /** Wraps an existing DEK under the keyring's current key. */
  wrap(
    pc: ProviderContext,
    b: KekBinding,
    dek: Uint8Array,
  ): Promise<WrappedDek>;
  /** The DEK, under the key recorded in `w.kek` (never the keyring's current one). */
  unwrap(
    pc: ProviderContext,
    b: KekBinding,
    w: WrappedDek,
  ): Promise<Uint8Array>;
  /**
   * Re-wraps under `targetKeyArn` without the DEK leaving the provider (KMS
   * ReEncrypt); only when source and target share region and account. The
   * component never calls it: KEK rotation uses `rekey`. It stays on the
   * port as the KMS provider's own helper, tested on its own.
   */
  rewrap?(
    pc: ProviderContext,
    b: KekBinding,
    w: WrappedDek,
    targetKeyArn: string,
  ): Promise<WrappedDek>;
  /**
   * Re-wraps `w`'s DEK, unchanged, under the key new wraps of `b` would use
   * now (KEK rotation): env, the keyring's highest version; KMS, the key the
   * credentials name for the tenant with purpose `rewrap`, else the
   * keyring's `keyId`. Null, with nothing else done, when `w` is already
   * under that key. How it re-wraps (in one call, or by unwrapping and
   * wrapping) is the provider's.
   */
  rekey(
    pc: ProviderContext,
    b: KekBinding,
    w: WrappedDek,
  ): Promise<WrappedDek | null>;
  /**
   * The keyring's readiness round trip for the probe group `CHECK_GROUP`
   * (generate, unwrap, seal and open), with its steps; stores nothing. A
   * step's detail never carries a credential, key bytes or the probe.
   */
  check(pc: ProviderContext): Promise<CheckReport[number]>;
  /**
   * Which of the keyring's groups need a key that `report` found missing:
   * a predicate over a group's `kek`, or null when the check found none
   * missing (then nothing is counted). `report` is the object this
   * provider's own `check` returned, unchanged. The component counts the
   * matching groups into `groupsNeedingMissingVersions`; it never reads a
   * `KekRef`'s fields itself.
   */
  missing?(report: CheckReport[number]): ((kek: KekRef) => boolean) | null;
}

/** The group a readiness check's probe is bound to (nothing is stored under it). */
export const CHECK_GROUP = "cs:check";
