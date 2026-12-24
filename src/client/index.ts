import type {
  GenericActionCtx,
  GenericDataModel,
  GenericMutationCtx,
  GenericQueryCtx,
} from "convex/server";
import type { ComponentApi } from "../component/_generated/component.js";
import { fromConvexError } from "../shared/convexErrors.js";
import type { SecretsOptions } from "../shared/convexTypes.js";
import { SecretsError } from "../shared/errors.js";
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

import { buildConfig } from "./config.js";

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

const asQuery = (ctx: RunQueryCtx) => ctx as QueryCtx;
const asMutation = (ctx: RunMutationCtx) => ctx as MutationCtx;
/** An action's ctx, or null for a query's or mutation's (no `runAction`). */
const asAction = (ctx: RunQueryCtx): ActionCtx | null =>
  "runAction" in ctx ? (ctx as ActionCtx) : null;

/**
 * Runs a component call, re-throwing the component's errors as the
 * `SecretsError` they were (its code and fields), and anything else as is.
 */
async function call<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    throw fromConvexError(e);
  }
}

/** `{ tenant? }`: present only when given, so no `undefined` reaches an args object. */
const tenantOf = (a: { tenant?: Tenant }) =>
  a.tenant === undefined ? {} : { tenant: a.tenant };

const groupArgs = (a: GroupRef) => ({ ...tenantOf(a), group: a.group });
const secretArgs = (a: SecretRef) => ({ ...groupArgs(a), name: a.name });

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
  async createGroup(
    ctx: RunActionCtx,
    args: GroupRef & { keyring: KeyringName },
  ): Promise<{ created: boolean; dekVersion: number }> {
    return await call(async () =>
      ctx.runAction(this.component.groups.create, {
        ...(await buildConfig(this.options)),
        ...groupArgs(args),
        keyring: args.keyring,
      }),
    );
  }

  /**
   * Stores a value. From a mutation the group must exist and be an env
   * keyring's; from an action, `keyring` creates the group when missing.
   */
  async put(
    ctx: RunMutationCtx,
    args: SecretRef & {
      value: string;
      hint?: HintSpec;
      keyring?: KeyringName;
    },
  ): Promise<void> {
    const put = {
      ...secretArgs(args),
      value: args.value,
      ...(args.hint === undefined ? {} : { hint: args.hint }),
      ...(args.keyring === undefined ? {} : { keyring: args.keyring }),
    };
    const inAction = asAction(ctx);
    await call(async () => {
      if (inAction !== null) {
        await inAction.runAction(this.component.secrets.putAction, {
          ...(await buildConfig(this.options)),
          ...put,
        });
      } else {
        await asMutation(ctx).runMutation(
          this.component.secrets.putMutation,
          put,
        );
      }
    });
  }

  /** A secret's value, or `{ ok: false, reason: "not_found" }`. */
  async get(ctx: RunQueryCtx, args: SecretRef): Promise<GetResult> {
    const inAction = asAction(ctx);
    return await call(async () =>
      inAction !== null
        ? inAction.runAction(this.component.secrets.getAction, {
            ...(await buildConfig(this.options)),
            ...secretArgs(args),
          })
        : asQuery(ctx).runQuery(this.component.secrets.get, secretArgs(args)),
    );
  }

  /** A secret's value; `not_found` when missing. */
  async getOrThrow(ctx: RunQueryCtx, args: SecretRef): Promise<string> {
    const got = await this.get(ctx, args);
    if (got.ok) return got.value;
    throw new SecretsError(
      "not_found",
      `secret "${args.name}" in group "${args.group}"${
        args.tenant === undefined ? "" : ` of tenant "${args.tenant}"`
      } was not found`,
      { ...tenantOf(args), group: args.group, secretName: args.name },
    );
  }

  /** A group's secret names and hints, never values. */
  async list(ctx: RunQueryCtx, args: GroupRef): Promise<ListedSecret[]> {
    return await call(() =>
      asQuery(ctx).runQuery(this.component.secrets.list, groupArgs(args)),
    );
  }

  /** Deletes a secret; false when there was none. */
  async delete(ctx: RunMutationCtx, args: SecretRef): Promise<boolean> {
    return await call(() =>
      asMutation(ctx).runMutation(
        this.component.secrets.delete,
        secretArgs(args),
      ),
    );
  }

  /** Deletes a group's secrets and its wrapped DEK; false when there was none. */
  async deleteGroup(ctx: RunMutationCtx, args: GroupRef): Promise<boolean> {
    return await call(() =>
      asMutation(ctx).runMutation(
        this.component.groups.delete,
        groupArgs(args),
      ),
    );
  }

  /**
   * The group's DEK, for a trusted worker; `release_refused` unless the
   * group's keyring is `releasable`. Recorded with `purpose`.
   */
  async releaseKey(
    ctx: RunActionCtx,
    args: GroupRef & { purpose: string },
  ): Promise<ReleasedKey> {
    return await call(async () =>
      ctx.runAction(this.component.release.releaseKey, {
        ...(await buildConfig(this.options)),
        ...groupArgs(args),
        purpose: args.purpose,
      }),
    );
  }

  /** The group's ciphertexts for a worker holding its DEK, or null. Never plaintext. */
  async sealed(ctx: RunQueryCtx, args: GroupRef): Promise<SealedGroup | null> {
    return await call(() =>
      asQuery(ctx).runQuery(this.component.release.sealed, groupArgs(args)),
    );
  }

  /**
   * Starts (or resumes) re-wrapping every group of `keyring` under its
   * current KEK, as a job on the scheduler; `job` reports its progress.
   */
  async rotateKek(
    ctx: RunMutationCtx,
    args: { keyring: KeyringName },
  ): Promise<{ jobId: string }> {
    return await call(async () =>
      asMutation(ctx).runMutation(this.component.rotation.rotateKek, {
        ...(await buildConfig(this.options)),
        keyring: args.keyring,
      }),
    );
  }

  /** A new DEK for the group, its secrets re-encrypted in one step. */
  async rotateGroup(
    ctx: RunActionCtx,
    args: GroupRef,
  ): Promise<{ dekVersion: number }> {
    return await call(async () =>
      ctx.runAction(this.component.rotation.rotateGroup, {
        ...(await buildConfig(this.options)),
        ...groupArgs(args),
      }),
    );
  }

  /** Re-wraps the group's DEK under keyring `to`; the DEK and values are unchanged. */
  async moveGroup(
    ctx: RunActionCtx,
    args: GroupRef & { to: KeyringName },
  ): Promise<void> {
    await call(async () =>
      ctx.runAction(this.component.rotation.moveGroup, {
        ...(await buildConfig(this.options)),
        ...groupArgs(args),
        to: args.to,
      }),
    );
  }

  /** A rotation job's progress, or null for an id that names no job. */
  async job(
    ctx: RunQueryCtx,
    args: { jobId: string },
  ): Promise<JobStatus | null> {
    return await call(() =>
      asQuery(ctx).runQuery(this.component.rotation.job, {
        jobId: args.jobId,
      }),
    );
  }

  /**
   * A readiness round trip for each keyring (or the one named): for an env
   * keyring the versions present and the groups needing a missing one; for
   * a KMS keyring the credentials, the key, the round trip and its latency,
   * with ranked likely causes when AWS refuses. Stores nothing but one
   * `check` event a keyring.
   */
  async check(
    ctx: RunActionCtx,
    args: { keyring?: KeyringName } = {},
  ): Promise<CheckReport> {
    return await call(async () =>
      ctx.runAction(this.component.check.check, {
        ...(await buildConfig(this.options)),
        ...(args.keyring === undefined ? {} : { keyring: args.keyring }),
      }),
    );
  }

  /**
   * Events (changes, releases, checks; never values), newest first: all, a
   * tenant's, or a group's (without `tenant`, the single-tenant group of that
   * name). `limit` is 1 to 200, default 50; `cursor` continues a page. A cursor
   * belongs to the filter (`tenant`/`group`) that produced it: reusing it with
   * another filter, or passing a malformed one, fails.
   */
  async events(
    ctx: RunQueryCtx,
    args: {
      cursor?: string;
      limit?: number;
      tenant?: Tenant;
      group?: GroupName;
    } = {},
  ): Promise<EventsPage> {
    return await call(() =>
      asQuery(ctx).runQuery(this.component.events.events, {
        ...(args.cursor === undefined ? {} : { cursor: args.cursor }),
        ...(args.limit === undefined ? {} : { limit: args.limit }),
        ...tenantOf(args),
        ...(args.group === undefined ? {} : { group: args.group }),
      }),
    );
  }

  /** Deletes events older than `before`, at most 500 a call; `more` when some remain. */
  async pruneEvents(
    ctx: RunMutationCtx,
    args: { before: number },
  ): Promise<{ deleted: number; more: boolean }> {
    return await call(() =>
      asMutation(ctx).runMutation(this.component.events.pruneEvents, {
        before: args.before,
      }),
    );
  }
}
