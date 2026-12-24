import type {
  GenericActionCtx,
  GenericDataModel,
  GenericMutationCtx,
  GenericQueryCtx,
} from "convex/server";
import type { ComponentApi } from "../component/_generated/component.js";
import type { SecretsOptions } from "../shared/convexTypes.js";
import { validateOptions } from "../shared/names.js";
import type {
  CheckReport,
  EventsPage,
  GetResult,
  GroupName,
  GroupRef,
  HintSpec,
  JobStatus,
  KeyringName,
  ListedSecret,
  ReleasedKey,
  SealedGroup,
  SecretRef,
  Tenant,
} from "../shared/types.js";

export type {
  CredentialsHandle,
  KeyringDecl,
  SecretsOptions,
} from "../shared/convexTypes.js";
export {
  SecretsError,
  type SecretsErrorData,
  type SecretsErrorFields,
} from "../shared/errors.js";
export type {
  CheckReport,
  CheckStep,
  Credentials,
  CredentialsArgs,
  ErrorCode,
  EventsPage,
  GetResult,
  GroupName,
  GroupRef,
  HintSpec,
  JobStatus,
  KeyringKind,
  KeyringName,
  ListedSecret,
  Purpose,
  ReleasedKey,
  SealedGroup,
  SecretName,
  SecretRef,
  SecretsEvent,
  SecretsEventKind,
  Tenant,
  UnavailableGroup,
} from "../shared/types.js";
export { credentialsArgs } from "../shared/validators.js";
export {
  type AwsEnvCredentialNames,
  awsEnvCredentials,
} from "./credentials.js";

type QueryCtx = Pick<GenericQueryCtx<GenericDataModel>, "runQuery">;
type MutationCtx = Pick<
  GenericMutationCtx<GenericDataModel>,
  "runQuery" | "runMutation"
>;
type ActionCtx = Pick<
  GenericActionCtx<GenericDataModel>,
  "runQuery" | "runMutation" | "runAction"
>;
// Convex types `runQuery` and `runMutation` differently in an action
// context, so each method takes either; the calls themselves are the same.
type RunQueryCtx = QueryCtx | MutationCtx | ActionCtx;
type RunMutationCtx = MutationCtx | ActionCtx;
/** An action's ctx only (a query or mutation ctx has no `runAction`). */
type RunActionCtx = ActionCtx;

const notImplemented = (): never => {
  throw new Error("not implemented");
};

/**
 * An app's handle on the secrets component:
 * `new Secrets(components.secrets, { keyrings: { … } })`.
 *
 * Methods typed with an action ctx need one (a query or mutation ctx is a
 * type error). `get` and `put` can't know a group's keyring statically: from
 * a query or mutation, a KMS keyring's group throws `wrong_context`.
 */
export class Secrets {
  constructor(
    public component: ComponentApi,
    public options: SecretsOptions,
  ) {
    validateOptions(options);
  }

  /**
   * Creates a group under `keyring` (a new DEK, generated here, so an action).
   * Idempotent: a group already under the same keyring is returned with
   * `created: false`; under another keyring is `invalid_argument`.
   */
  createGroup(
    _ctx: RunActionCtx,
    _args: GroupRef & { keyring: KeyringName },
  ): Promise<{ created: boolean; dekVersion: number }> {
    return notImplemented();
  }

  /**
   * Stores a value. From a mutation the group must exist and be an env
   * keyring's; from an action, `keyring` creates the group when missing.
   */
  put(
    _ctx: RunMutationCtx,
    _args: SecretRef & {
      value: string;
      hint?: HintSpec;
      keyring?: KeyringName;
    },
  ): Promise<void> {
    return notImplemented();
  }

  /** A secret's value, or `{ ok: false, reason: "not_found" }`. */
  get(_ctx: RunQueryCtx, _args: SecretRef): Promise<GetResult> {
    return notImplemented();
  }

  /** A secret's value; `not_found` when missing. */
  getOrThrow(_ctx: RunQueryCtx, _args: SecretRef): Promise<string> {
    return notImplemented();
  }

  /** A group's secret names and hints, never values. */
  list(_ctx: RunQueryCtx, _args: GroupRef): Promise<ListedSecret[]> {
    return notImplemented();
  }

  /** Deletes a secret; false when there was none. */
  delete(_ctx: RunMutationCtx, _args: SecretRef): Promise<boolean> {
    return notImplemented();
  }

  /** Deletes a group's secrets and its wrapped DEK; false when there was none. */
  deleteGroup(_ctx: RunMutationCtx, _args: GroupRef): Promise<boolean> {
    return notImplemented();
  }

  /** The group's DEK, for a trusted worker; `release_refused` unless the keyring is `releasable`. */
  releaseKey(
    _ctx: RunActionCtx,
    _args: GroupRef & { purpose: string },
  ): Promise<ReleasedKey> {
    return notImplemented();
  }

  /** The group's ciphertexts for a worker holding its DEK, or null. Never plaintext. */
  sealed(_ctx: RunQueryCtx, _args: GroupRef): Promise<SealedGroup | null> {
    return notImplemented();
  }

  /** Starts (or resumes) re-wrapping every group of `keyring` under its current KEK. */
  rotateKek(
    _ctx: RunMutationCtx,
    _args: { keyring: KeyringName },
  ): Promise<{ jobId: string }> {
    return notImplemented();
  }

  /** A new DEK for the group, its secrets re-encrypted in one step. */
  rotateGroup(
    _ctx: RunActionCtx,
    _args: GroupRef,
  ): Promise<{ dekVersion: number }> {
    return notImplemented();
  }

  /** Re-wraps the group's DEK under keyring `to`; the DEK and values are unchanged. */
  moveGroup(
    _ctx: RunActionCtx,
    _args: GroupRef & { to: KeyringName },
  ): Promise<void> {
    return notImplemented();
  }

  /** A rotation job's progress, or null. */
  job(_ctx: RunQueryCtx, _args: { jobId: string }): Promise<JobStatus | null> {
    return notImplemented();
  }

  /** A readiness round trip for each keyring (or one); stores nothing. */
  check(
    _ctx: RunActionCtx,
    _args: { keyring?: KeyringName },
  ): Promise<CheckReport> {
    return notImplemented();
  }

  /** Events, newest first. */
  events(
    _ctx: RunQueryCtx,
    _args: {
      cursor?: string;
      limit?: number;
      tenant?: Tenant;
      group?: GroupName;
    },
  ): Promise<EventsPage> {
    return notImplemented();
  }

  /** Deletes events older than `before`, at most 500 a call; `more` when some remain. */
  pruneEvents(
    _ctx: RunMutationCtx,
    _args: { before: number },
  ): Promise<{ deleted: number; more: boolean }> {
    return notImplemented();
  }
}
