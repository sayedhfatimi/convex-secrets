import { v } from "convex/values";
import { providerFor } from "../providers/registry.js";
import type {
  KekProvider,
  ProviderContext,
  WrappedDek,
} from "../providers/types.js";
import { toConvexError } from "../shared/convexErrors.js";
import { SecretsError, type SecretsErrorFields } from "../shared/errors.js";
import {
  assertGroupName,
  assertKeyringName,
  assertTenant,
} from "../shared/names.js";
import {
  type KekBinding,
  type KeyringConfig,
  type KeyringKind,
  MAX_BATCH,
  type SecretsConfig,
} from "../shared/types.js";
import { vKekRef, vSecretsConfig } from "../shared/validators.js";
import { internal } from "./_generated/api.js";
import type { Doc } from "./_generated/dataModel.js";
import {
  type ActionCtx,
  action,
  env,
  internalMutation,
  internalQuery,
  type MutationCtx,
  mutation,
  type QueryCtx,
} from "./_generated/server.js";
import { assertKeyCurrent, recordConfig } from "./config.js";
import { providerAccess } from "./credentials.js";
import { recordEvent } from "./events.js";

/**
 * Groups: one row each, holding the group's wrapped DEK and what wrapped it.
 * A DEK is generated only in an action (`create`); the row is written by an
 * internal mutation that keeps an existing row rather than replace it. Also
 * the helpers every path uses to reach a group's DEK: queries and mutations
 * only through a provider that is `inTransaction`, actions through the
 * keyring's provider with the app's config.
 */

export type GroupRow = Doc<"groups">;

/** The functions' args naming a group. */
export const groupArgs = {
  tenant: v.optional(v.string()),
  group: v.string(),
};

/** The args of an action: the config the client built, and its hash. */
export const configArgs = { config: vSecretsConfig, hash: v.string() };

const vCreated = v.object({ created: v.boolean(), dekVersion: v.number() });

/**
 * Runs a handler, turning a `SecretsError` into the `ConvexError` that
 * crosses the component boundary with its code and fields intact. Anything
 * else (a `ConvexError` from a function this one called) passes unchanged.
 */
export async function boundary<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof SecretsError) throw toConvexError(e);
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Names and where things are
// ---------------------------------------------------------------------------

export function assertGroupRef(a: { tenant?: string; group: string }): void {
  if (a.tenant !== undefined) assertTenant(a.tenant);
  assertGroupName(a.group);
}

/** A group as errors name it: identifiers only. */
export function groupFields(a: {
  tenant?: string;
  group: string;
  keyring?: string;
}): SecretsErrorFields {
  const f: SecretsErrorFields = { group: a.group };
  if (a.tenant !== undefined) f.tenant = a.tenant;
  if (a.keyring !== undefined) f.keyring = a.keyring;
  return f;
}

/** `group "g"` or `group "g" of tenant "t"`, for messages. */
export function describeGroup(a: { tenant?: string; group: string }): string {
  return `group "${a.group}"${a.tenant === undefined ? "" : ` of tenant "${a.tenant}"`}`;
}

/** What the group's DEK is bound to: its tenant, name and keyring. */
export function bindingOf(row: GroupRow): KekBinding {
  const b: KekBinding = { group: row.group, keyring: row.keyring };
  if (row.tenant !== undefined) b.tenant = row.tenant;
  return b;
}

export const wrappedOf = (row: GroupRow): WrappedDek => ({
  wrappedDek: row.wrappedDek,
  kek: row.kek,
});

/** The group row for tenant (or none) and group name, or null. */
export async function findGroup(
  ctx: Pick<QueryCtx, "db">,
  tenant: string | undefined,
  group: string,
): Promise<GroupRow | null> {
  // Equality on the optional field: `undefined` finds the untenanted group.
  return await ctx.db
    .query("groups")
    .withIndex("by_tenant_group", (q) =>
      q.eq("tenant", tenant).eq("group", group),
    )
    .unique();
}

/** `invalid_argument` unless the existing group is under `keyring`. */
export function assertSameKeyring(row: GroupRow, keyring: string): void {
  if (row.keyring === keyring) return;
  throw new SecretsError(
    "invalid_argument",
    `${describeGroup(row)} exists under keyring "${row.keyring}", not "${keyring}"`,
    groupFields({ ...row, keyring }),
  );
}

/** The declared keyring, or undefined. */
function declOf(
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
): KeyringConfig | undefined {
  return Object.hasOwn(config.keyrings, keyring)
    ? config.keyrings[keyring]
    : undefined;
}

/**
 * The keyring `keyring` as `config` declares it: its name checked, then
 * `invalid_argument` (naming it, and the group `where` when given) unless
 * it is declared.
 */
export function declaredKeyring(
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
  where: { tenant?: string; group?: string } = {},
): KeyringConfig {
  assertKeyringName(keyring);
  const declared = declOf(config, keyring);
  if (declared === undefined) {
    throw new SecretsError(
      "invalid_argument",
      `keyring "${keyring}" is not declared`,
      {
        keyring,
        ...(where.tenant === undefined ? {} : { tenant: where.tenant }),
        ...(where.group === undefined ? {} : { group: where.group }),
      },
    );
  }
  return declared;
}

// ---------------------------------------------------------------------------
// Provider contexts
// ---------------------------------------------------------------------------

/** The component's `SECRETS_KEKS`, read when a provider asks, inside a handler. */
const readKeks = () => env.SECRETS_KEKS;

/**
 * A query's or mutation's context for the provider of a stored group: no
 * config reaches these paths, so the keyring's declaration is only its kind,
 * which is all an in-transaction provider uses (with `keks`).
 */
function transactionContext(row: GroupRow): ProviderContext {
  return {
    keyring: row.keyring,
    decl: { kek: row.kek.kind } as KeyringConfig,
    now: () => Date.now(),
    // Nothing in a transaction waits.
    sleep: async () => {},
    keks: readKeks,
  };
}

/**
 * The keyring as the app declares it, for an action on the group `where`
 * whose key is of kind `kind`. Refused with `invalid_argument` when the
 * config doesn't declare it, or declares it with another kind than the one
 * that wrapped the group's DEK (reading it needs that kind's provider and
 * that kind's declaration; moving it is `moveGroup`'s).
 */
export function declaredFor(
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
  kind: KeyringKind,
  where: { tenant?: string; group: string },
): KeyringConfig {
  const fields = groupFields({ ...where, keyring });
  const declared = declaredKeyring(config, keyring, where);
  if (declared.kek !== kind) {
    throw new SecretsError(
      "invalid_argument",
      `keyring "${keyring}" is declared with kek "${declared.kek}", but ${describeGroup(where)} is wrapped by kek "${kind}"`,
      fields,
    );
  }
  return declared;
}

/**
 * An action's context for `keyring`'s provider of kind `kind`, acting on
 * the group `where`: the keyring as the app declared it (`declaredFor`
 * refuses an undeclared keyring or one of another kind), the credentials
 * closure and test endpoint from the config, and the runtime seams.
 */
export function actionContext(
  ctx: Pick<ActionCtx, "runQuery" | "runAction">,
  config: SecretsConfig,
  keyring: string,
  kind: KeyringKind,
  where: { tenant?: string; group: string },
): ProviderContext {
  const decl = declaredFor(config, keyring, kind, where);
  return {
    keyring,
    decl,
    ...providerAccess(ctx, config, keyring),
    now: () => Date.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    keks: readKeks,
  };
}

/**
 * The provider of a stored group, for a query or mutation: `wrong_context`,
 * before any crypto, when its keys are reachable only from an action.
 */
export function transactionProvider(row: GroupRow): KekProvider {
  const provider = providerFor(row.kek.kind);
  if (!provider.inTransaction) {
    throw new SecretsError(
      "wrong_context",
      `${describeGroup(row)} is under keyring "${row.keyring}", whose key is reachable only from an action: call this from an action`,
      groupFields(row),
    );
  }
  return provider;
}

/**
 * The group's DEK in a query or mutation (`transactionProvider` checked
 * first). A fresh buffer: the caller zeroes it when done.
 */
export async function dekInTransaction(row: GroupRow): Promise<Uint8Array> {
  const provider = transactionProvider(row);
  return await provider.unwrap(
    transactionContext(row),
    bindingOf(row),
    wrappedOf(row),
  );
}

/**
 * The group's DEK in an action, under the key recorded with it; the group's
 * keyring must be declared, with that kind. A fresh buffer: the caller
 * zeroes it when done.
 */
export async function dekInAction(
  ctx: Pick<ActionCtx, "runQuery" | "runAction">,
  config: SecretsConfig,
  row: GroupRow,
): Promise<Uint8Array> {
  return await providerFor(row.kek.kind).unwrap(
    actionContext(ctx, config, row.keyring, row.kek.kind, row),
    bindingOf(row),
    wrappedOf(row),
  );
}

// ---------------------------------------------------------------------------
// Creating
// ---------------------------------------------------------------------------

type CreateArgs = {
  config: SecretsConfig;
  hash: string;
  /**
   * When the creating call began, for `insert`'s check against a KEK
   * rotation: the start of the action calling, else when `createIn` was.
   */
  calledAt?: number;
  tenant?: string;
  group: string;
  keyring: string;
};

/**
 * Creates the group in an action: a new DEK from the keyring's provider,
 * then `insert`, which keeps a row that appeared meanwhile. `dek` is the
 * new DEK only when this call's row was the one written (`wrappedDek` says
 * which), so a caller may seal under it without unwrapping again.
 */
export async function createIn(
  ctx: ActionCtx,
  a: CreateArgs,
): Promise<{
  created: boolean;
  dekVersion: number;
  fresh?: { dek: Uint8Array; wrappedDek: string };
}> {
  const calledAt = a.calledAt ?? Date.now();
  assertGroupRef(a);
  const decl = declaredKeyring(a.config, a.keyring, a);
  const where = { ...(a.tenant === undefined ? {} : { tenant: a.tenant }) };
  const existing = await ctx.runQuery(internal.groups.load, {
    ...where,
    group: a.group,
  });
  if (existing !== null) {
    assertSameKeyring(existing, a.keyring);
    return { created: false, dekVersion: existing.dekVersion };
  }
  const binding: KekBinding = { ...where, group: a.group, keyring: a.keyring };
  const made = await providerFor(decl.kek).generate(
    actionContext(ctx, a.config, a.keyring, decl.kek, a),
    binding,
  );
  let result: { created: boolean; dekVersion: number };
  try {
    result = await ctx.runMutation(internal.groups.insert, {
      config: a.config,
      hash: a.hash,
      calledAt,
      ...where,
      group: a.group,
      keyring: a.keyring,
      wrappedDek: made.wrappedDek,
      kek: made.kek,
    });
  } catch (e) {
    // Nothing stored this DEK's wrapping: it wraps nothing.
    made.dek.fill(0);
    throw e;
  }
  if (!result.created) {
    // Another call created it first: this DEK wraps nothing.
    made.dek.fill(0);
    return result;
  }
  return {
    ...result,
    fresh: { dek: made.dek, wrappedDek: made.wrappedDek },
  };
}

/**
 * Creates a group under `keyring`, generating its DEK (so an action).
 * Idempotent: a group already under that keyring is kept, `created: false`;
 * under another keyring, `invalid_argument`.
 */
export const create = action({
  args: { ...configArgs, ...groupArgs, keyring: v.string() },
  returns: vCreated,
  handler: (ctx, a) =>
    boundary(async () => {
      const { fresh, ...result } = await createIn(ctx, a);
      fresh?.dek.fill(0);
      return result;
    }),
});

/**
 * Inserts the group with the wrapped DEK an action made, unless a row
 * exists for `[tenant, group]`: then the new DEK is discarded and the
 * existing row kept (another keyring: `invalid_argument`). Refused
 * (`invalid_argument`, nothing written) when the DEK may be wrapped under
 * a key a KEK rotation of the keyring replaced: a `rotateKek` job started
 * or resumed once the call had begun (`calledAt`), or the call's config
 * naming a key the latest job replaced (`assertKeyCurrent`). Refused, not
 * retried: the action's config, and the `SECRETS_KEKS` it sees, may still
 * be the old ones, so the caller calls again. Records the config by hash,
 * the keyring's key as seen, and a `group_created` event when it inserts.
 */
export const insert = internalMutation({
  args: {
    ...configArgs,
    calledAt: v.number(),
    ...groupArgs,
    keyring: v.string(),
    wrappedDek: v.string(),
    kek: vKekRef,
  },
  returns: vCreated,
  handler: (ctx, a) =>
    boundary(async () => {
      assertGroupRef(a);
      const existing = await findGroup(ctx, a.tenant, a.group);
      if (existing !== null) {
        assertSameKeyring(existing, a.keyring);
        return { created: false, dekVersion: existing.dekVersion };
      }
      await assertKeyCurrent(ctx, a, a.keyring, {
        subject: `${describeGroup(a)} was not created`,
        fields: groupFields(a),
      });
      await recordConfig(ctx, a.config, a.hash);
      const now = Date.now();
      await ctx.db.insert("groups", {
        ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
        group: a.group,
        keyring: a.keyring,
        dekVersion: 1,
        revision: 0,
        secretCount: 0,
        wrappedDek: a.wrappedDek,
        kek: a.kek,
        createdAt: now,
        updatedAt: now,
      });
      await recordEvent(ctx, { kind: "group_created", ...groupFieldsOf(a) });
      return { created: true, dekVersion: 1 };
    }),
});

/** The group row, for an action. */
export const load = internalQuery({
  args: groupArgs,
  handler: async (ctx, a) => await findGroup(ctx, a.tenant, a.group),
});

// ---------------------------------------------------------------------------
// Deleting
// ---------------------------------------------------------------------------

/** An event's where: tenant, group and keyring. */
export function groupFieldsOf(a: {
  tenant?: string;
  group: string;
  keyring: string;
}): { tenant?: string; group: string; keyring: string } {
  return {
    ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
    group: a.group,
    keyring: a.keyring,
  };
}

/**
 * The most secrets one group delete removes: with the group row and its
 * event, the mutation writes at most `MAX_BATCH` rows.
 */
const MAX_GROUP_DELETE = MAX_BATCH - 2;

/**
 * Deletes a group's secrets and its wrapped DEK, so nothing sealed under
 * that DEK opens through the component again. False when there was no such
 * group. The cap keeps a group at `MAX_SECRETS_PER_GROUP` secrets, but the
 * secrets are read by the group's id, not counted from `secretCount`, so a
 * drifted count never leaves a secret pointing at a deleted group; a group
 * with more than `MAX_GROUP_DELETE` (which the cap should make impossible)
 * is refused whole, with nothing deleted.
 */
async function deleteGroupIn(
  ctx: MutationCtx,
  a: { tenant?: string; group: string },
): Promise<boolean> {
  assertGroupRef(a);
  const row = await findGroup(ctx, a.tenant, a.group);
  if (row === null) return false;
  const secrets = await ctx.db
    .query("secrets")
    .withIndex("by_group_name", (q) => q.eq("groupId", row._id))
    .take(MAX_GROUP_DELETE + 1);
  if (secrets.length > MAX_GROUP_DELETE) {
    throw new SecretsError(
      "invalid_argument",
      `${describeGroup(row)} holds more than ${MAX_GROUP_DELETE} secrets, more than one mutation can delete: delete some of its secrets first`,
      groupFields(row),
    );
  }
  for (const secret of secrets) await ctx.db.delete(secret._id);
  await ctx.db.delete(row._id);
  await recordEvent(ctx, { kind: "group_deleted", ...groupFieldsOf(row) });
  return true;
}

const deleteGroup = mutation({
  args: groupArgs,
  returns: v.boolean(),
  handler: (ctx, a) => boundary(() => deleteGroupIn(ctx, a)),
});

export { deleteGroup as delete };
