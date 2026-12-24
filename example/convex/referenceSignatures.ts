// Follows convex-fleet 0.6.0 (example/convex/referenceSignatures.ts), same
// author, Apache-2.0.
import type {
  CheckReport,
  CredentialsHandle,
  EventsPage,
  GetResult,
  GroupName,
  GroupRef,
  HintSpec,
  JobStatus,
  KeyringDecl,
  KeyringName,
  ListedSecret,
  ReleasedKey,
  SealedGroup,
  SecretRef,
  Secrets,
  SecretsOptions,
  Tenant,
} from "../../src/client/index.js";
import type { ComponentApi } from "../../src/component/_generated/component.js";
import type { ActionCtx, MutationCtx, QueryCtx } from "./_generated/server";
import type { Equals, Expect, SECRETS_MEMBERS } from "./referenceNames";

/**
 * The documented signatures. Each member is copied verbatim into
 * `docs/reference/`, and the assertions at the bottom make `tsc` fail when a
 * member drifts from the real `Secrets` class. This file holds only types, no
 * Convex functions.
 */

// biome-ignore format: documented signatures are copied verbatim into docs/reference
interface SecretsMethods {
  createGroup(ctx: ActionCtx, args: GroupRef & { keyring: KeyringName }): Promise<{ created: boolean; dekVersion: number }>;
  put(ctx: MutationCtx | ActionCtx, args: SecretRef & { value: string; hint?: HintSpec; keyring?: KeyringName }): Promise<void>;
  get(ctx: QueryCtx | MutationCtx | ActionCtx, args: SecretRef): Promise<GetResult>;
  getOrThrow(ctx: QueryCtx | MutationCtx | ActionCtx, args: SecretRef): Promise<string>;
  list(ctx: QueryCtx | MutationCtx | ActionCtx, args: GroupRef): Promise<ListedSecret[]>;
  delete(ctx: MutationCtx | ActionCtx, args: SecretRef): Promise<boolean>;
  deleteGroup(ctx: MutationCtx | ActionCtx, args: GroupRef): Promise<boolean>;
  releaseKey(ctx: ActionCtx, args: GroupRef & { purpose: string }): Promise<ReleasedKey>;
  sealed(ctx: QueryCtx | MutationCtx | ActionCtx, args: GroupRef): Promise<SealedGroup | null>;
  rotateKek(ctx: MutationCtx | ActionCtx, args: { keyring: KeyringName }): Promise<{ jobId: string }>;
  rotateGroup(ctx: ActionCtx, args: GroupRef): Promise<{ dekVersion: number }>;
  moveGroup(ctx: ActionCtx, args: GroupRef & { to: KeyringName }): Promise<void>;
  job(ctx: QueryCtx | MutationCtx | ActionCtx, args: { jobId: string }): Promise<JobStatus | null>;
  check(ctx: ActionCtx, args?: { keyring?: KeyringName }): Promise<CheckReport>;
  events(ctx: QueryCtx | MutationCtx | ActionCtx, args?: { cursor?: string; limit?: number; tenant?: Tenant; group?: GroupName }): Promise<EventsPage>;
  pruneEvents(ctx: MutationCtx | ActionCtx, args: { before: number }): Promise<{ deleted: number; more: boolean }>;
}

// biome-ignore format: documented signatures are copied verbatim into docs/reference
interface SecretsConstructor {
  new (component: ComponentApi, options: SecretsOptions): Secrets;
}

// biome-ignore format: documented signatures are copied verbatim into docs/reference
interface DocumentedOptions {
  keyrings: Record<KeyringName, KeyringDecl>;
  testEndpoints?: Record<KeyringName, string>;
}

// biome-ignore format: documented signatures are copied verbatim into docs/reference
type DocumentedKeyringDecl =
  | { kek: "env"; releasable?: boolean }
  | { kek: "aws-kms"; keyId: string; credentials: CredentialsHandle; context?: Record<string, string>; releasable?: boolean };

type Rest<F> = F extends (ctx: never, ...rest: infer R) => unknown ? R : never;
type Ret<F> = F extends (...args: never[]) => infer R ? R : never;
type HasCtx<F> = Parameters<
  F extends (...a: never[]) => unknown ? F : never
>[0];

/** Parameters after `ctx` and the return type match `Actual[K]`; each documented ctx kind is accepted. */
type Matches<Doc, Actual> = {
  [K in keyof Doc & keyof Actual]: Equals<
    Rest<Doc[K]>,
    Rest<Actual[K]>
  > extends true
    ? Equals<Ret<Doc[K]>, Ret<Actual[K]>> extends true
      ? HasCtx<Doc[K]> extends HasCtx<Actual[K]>
        ? true
        : false
      : false
    : false;
};
type AllTrue<T> = T[keyof T] extends true ? true : false;

export type _secretsKeys = Expect<
  Equals<
    keyof SecretsMethods,
    Exclude<(typeof SECRETS_MEMBERS)[number], "component" | "options">
  >
>;
export type _secrets = Expect<AllTrue<Matches<SecretsMethods, Secrets>>>;
export type _constructor = Expect<
  Equals<
    ConstructorParameters<SecretsConstructor>,
    ConstructorParameters<typeof Secrets>
  >
>;
export type _options = Expect<Equals<DocumentedOptions, SecretsOptions>>;
export type _keyringDecl = Expect<Equals<DocumentedKeyringDecl, KeyringDecl>>;
