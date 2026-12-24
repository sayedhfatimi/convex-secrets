import { v } from "convex/values";
import { utf8 } from "../crypto/bytes.js";
import { openValue, sealValue } from "../crypto/envelope.js";
import {
  hintTooLong,
  integrityFailed,
  SecretsError,
  valueTooLarge,
} from "../shared/errors.js";
import { assertKeyringName, assertSecretName } from "../shared/names.js";
import {
  type GetResult,
  type HintSpec,
  type ListedSecret,
  MAX_HINT_CHARS,
  MAX_SECRETS_PER_GROUP,
  MAX_VALUE_BYTES,
  type SecretRef,
} from "../shared/types.js";
import { vGetResult, vHintSpec, vListedSecret } from "../shared/validators.js";
import { internal } from "./_generated/api.js";
import type { Doc, Id } from "./_generated/dataModel.js";
import {
  action,
  internalMutation,
  internalQuery,
  type MutationCtx,
  mutation,
  type QueryCtx,
  query,
} from "./_generated/server.js";
import { recordEvent } from "./events.js";
import {
  assertGroupRef,
  assertSameKeyring,
  boundary,
  configArgs,
  createIn,
  dekInAction,
  dekInTransaction,
  describeGroup,
  findGroup,
  type GroupRow,
  groupArgs,
  groupFields,
  groupFieldsOf,
  transactionProvider,
} from "./groups.js";

/**
 * Secrets: one row each, its value sealed under the group's DEK. Env
 * keyrings read and write in queries and mutations as well as actions; a
 * keyring whose provider is not `inTransaction` only in actions. A mutation
 * puts only into a group that exists: creating one makes a DEK, which needs
 * an action.
 */

export type SecretRow = Doc<"secrets">;

const secretArgs = { ...groupArgs, name: v.string() };

const putArgs = {
  ...secretArgs,
  value: v.string(),
  hint: v.optional(vHintSpec),
  keyring: v.optional(v.string()),
};

/** How many times an action's put re-reads and re-seals a group that changed under it. */
const MAX_PUT_ATTEMPTS = 3;

const NOT_FOUND: GetResult = { ok: false, reason: "not_found" };

// ---------------------------------------------------------------------------
// Values and hints
// ---------------------------------------------------------------------------

export const refOf = (
  row: { tenant?: string; group: string },
  name: string,
): SecretRef => ({
  ...(row.tenant === undefined ? {} : { tenant: row.tenant }),
  group: row.group,
  name,
});

const MASK = "••••";
/** At least this many characters of a value stay hidden, or the hint is only the mask. */
const MIN_HIDDEN = 4;

/**
 * The hint stored with a value, made from the plaintext before it is
 * sealed: `last4` is the mask and the last 4 characters, `first8` the first
 * 8 and the mask, `{ text }` as given (at most `MAX_HINT_CHARS`), `none` or
 * absent no hint. A value too short to keep `MIN_HIDDEN` characters hidden
 * gets only the mask. Characters are code points.
 */
export function hintFor(
  spec: HintSpec | undefined,
  value: string,
  ref: SecretRef,
): string | undefined {
  if (spec === undefined || spec === "none") return undefined;
  if (typeof spec === "object") {
    const chars = [...spec.text].length;
    if (chars > MAX_HINT_CHARS) throw hintTooLong(ref, chars);
    return spec.text;
  }
  const chars = [...value];
  const shown = spec === "last4" ? 4 : 8;
  if (chars.length < shown + MIN_HIDDEN) return MASK;
  return spec === "last4"
    ? MASK + chars.slice(-shown).join("")
    : chars.slice(0, shown).join("") + MASK;
}

/** A put's names, value size and hint, checked before anything is read; the hint. */
function checkPut(a: {
  tenant?: string;
  group: string;
  name: string;
  value: string;
  hint?: HintSpec;
  keyring?: string;
}): string | undefined {
  assertGroupRef(a);
  assertSecretName(a.name);
  if (a.keyring !== undefined) assertKeyringName(a.keyring);
  const ref = refOf(a, a.name);
  const bytes = utf8(a.value).length;
  if (bytes > MAX_VALUE_BYTES) throw valueTooLarge(ref, bytes);
  return hintFor(a.hint, a.value, ref);
}

function assertSecretRef(a: {
  tenant?: string;
  group: string;
  name: string;
}): void {
  assertGroupRef(a);
  assertSecretName(a.name);
}

/** The value sealed in `secret`; `integrity` (naming the keyring) when it fails to open. */
export async function openSecret(
  dek: Uint8Array,
  row: GroupRow,
  secret: Pick<SecretRow, "name" | "ciphertext">,
): Promise<string> {
  const ref = refOf(row, secret.name);
  try {
    return await openValue(dek, ref, secret.ciphertext);
  } catch (e) {
    if (e instanceof SecretsError && e.code === "integrity") {
      throw integrityFailed(ref, row.keyring);
    }
    throw e;
  }
}

/** Runs `fn` with an unwrapped DEK, then zeroes it, whatever `fn` did. */
export async function withDek<T>(
  dek: Uint8Array,
  fn: (dek: Uint8Array) => Promise<T>,
): Promise<T> {
  try {
    return await fn(dek);
  } finally {
    dek.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

async function findSecret(
  ctx: Pick<QueryCtx, "db">,
  groupId: Id<"groups">,
  name: string,
): Promise<SecretRow | null> {
  return await ctx.db
    .query("secrets")
    .withIndex("by_group_name", (q) =>
      q.eq("groupId", groupId).eq("name", name),
    )
    .unique();
}

/**
 * The secret's existing row, or null when a new one fits: the cap reads
 * only the group row's `secretCount`.
 */
async function roomFor(
  ctx: Pick<QueryCtx, "db">,
  row: GroupRow,
  name: string,
): Promise<SecretRow | null> {
  const existing = await findSecret(ctx, row._id, name);
  if (existing === null && row.secretCount >= MAX_SECRETS_PER_GROUP) {
    throw new SecretsError(
      "invalid_argument",
      `${describeGroup(row)} already holds ${MAX_SECRETS_PER_GROUP} secrets, the most a group may hold`,
      { ...groupFields(row), secretName: name },
    );
  }
  return existing;
}

/**
 * Writes the sealed value (replacing the hint, or clearing it), bumps the
 * group's `revision`, keeps `secretCount`, and records a `put` event.
 */
async function writeSecret(
  ctx: MutationCtx,
  row: GroupRow,
  existing: SecretRow | null,
  name: string,
  ciphertext: string,
  hint: string | undefined,
): Promise<void> {
  const now = Date.now();
  if (existing !== null) {
    // An undefined field in a patch removes it: a put without a hint clears it.
    await ctx.db.patch(existing._id, { ciphertext, hint, updatedAt: now });
  } else {
    await ctx.db.insert("secrets", {
      groupId: row._id,
      name,
      ciphertext,
      ...(hint === undefined ? {} : { hint }),
      createdAt: now,
      updatedAt: now,
    });
  }
  await ctx.db.patch(row._id, {
    revision: row.revision + 1,
    secretCount: row.secretCount + (existing === null ? 1 : 0),
    updatedAt: now,
  });
  await recordEvent(ctx, { kind: "put", ...groupFieldsOf(row), name });
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/**
 * Stores a value from a mutation: the group must exist (creating one makes
 * a DEK, which needs an action: `wrong_context`) and its provider must be
 * `inTransaction` (else `wrong_context`, before any crypto).
 */
export const putMutation = mutation({
  args: putArgs,
  returns: v.null(),
  handler: (ctx, a) =>
    boundary(async () => {
      const hint = checkPut(a);
      const row = await findGroup(ctx, a.tenant, a.group);
      if (row === null) {
        throw new SecretsError(
          "wrong_context",
          `${describeGroup(a)} does not exist, and creating a group needs an action: call createGroup, or put from an action with a keyring`,
          { ...groupFields(a), secretName: a.name },
        );
      }
      if (a.keyring !== undefined) assertSameKeyring(row, a.keyring);
      transactionProvider(row);
      const existing = await roomFor(ctx, row, a.name);
      const ciphertext = await withDek(await dekInTransaction(row), (dek) =>
        sealValue(dek, refOf(row, a.name), a.value),
      );
      await writeSecret(ctx, row, existing, a.name, ciphertext, hint);
      return null;
    }),
});

/**
 * Stores a value from an action, for any keyring. With `keyring`, a missing
 * group is created under it; without, a missing group is `not_found`. The
 * value is sealed here, then `write` stores it only if the same group row
 * is still at the DEK version it was sealed under; otherwise the group is
 * read again and the value sealed again, at most `MAX_PUT_ATTEMPTS` times,
 * so a put never lands under a DEK a rotation replaced, nor in a group
 * re-created under another DEK. Puts and deletes of other secrets, moves and
 * KEK rotations leave the DEK as it was, so they never make it seal again.
 * A group it creates is checked against KEK rotations from when the put
 * began (`createIn`'s `calledAt`): one started or resumed since refuses it.
 */
export const putAction = action({
  args: { ...configArgs, ...putArgs },
  returns: v.null(),
  handler: (ctx, a) =>
    boundary(async () => {
      const calledAt = Date.now();
      const hint = checkPut(a);
      const where = a.tenant === undefined ? {} : { tenant: a.tenant };
      let fresh: { dek: Uint8Array; wrappedDek: string } | undefined;
      try {
        for (let attempt = 0; attempt < MAX_PUT_ATTEMPTS; attempt++) {
          let row = await ctx.runQuery(internal.groups.load, {
            ...where,
            group: a.group,
          });
          if (row === null) {
            if (a.keyring === undefined) {
              throw new SecretsError(
                "not_found",
                `${describeGroup(a)} does not exist: pass a keyring to create it`,
                { ...groupFields(a), secretName: a.name },
              );
            }
            // A DEK from an earlier attempt whose group went away is spent.
            fresh?.dek.fill(0);
            fresh = (
              await createIn(ctx, {
                config: a.config,
                hash: a.hash,
                calledAt,
                ...where,
                group: a.group,
                keyring: a.keyring,
              })
            ).fresh;
            row = await ctx.runQuery(internal.groups.load, {
              ...where,
              group: a.group,
            });
            // Deleted again at once: start over.
            if (row === null) continue;
          }
          if (a.keyring !== undefined) assertSameKeyring(row, a.keyring);
          const seal = (dek: Uint8Array) =>
            sealValue(dek, refOf(row, a.name), a.value);
          // The fresh DEK is kept for a retry and zeroed in `finally`; one
          // unwrapped here is zeroed as soon as the value is sealed.
          const ciphertext =
            fresh !== undefined && fresh.wrappedDek === row.wrappedDek
              ? await seal(fresh.dek)
              : await withDek(await dekInAction(ctx, a.config, row), seal);
          const written = await ctx.runMutation(internal.secrets.write, {
            groupId: row._id,
            dekVersion: row.dekVersion,
            name: a.name,
            ciphertext,
            ...(hint === undefined ? {} : { hint }),
          });
          if (written) return null;
        }
      } finally {
        fresh?.dek.fill(0);
      }
      throw new SecretsError(
        "invalid_argument",
        `${describeGroup(a)} changed during the put ${MAX_PUT_ATTEMPTS} times: try again`,
        { ...groupFields(a), secretName: a.name },
      );
    }),
});

/**
 * An action's write: stores the sealed value only if group row `groupId`
 * still exists and is still at `dekVersion` (false otherwise, and nothing is
 * written). The cap is checked here, on the row as it is now. A put or
 * delete of another secret meanwhile doesn't matter: the value is bound to
 * its tenant, group and name and the DEK is unchanged; and this write bumps
 * `revision` in turn, so a DEK rotation that read the group before it reads
 * it again.
 */
export const write = internalMutation({
  args: {
    groupId: v.id("groups"),
    dekVersion: v.number(),
    name: v.string(),
    ciphertext: v.string(),
    hint: v.optional(v.string()),
  },
  returns: v.boolean(),
  handler: (ctx, a) =>
    boundary(async () => {
      const row = await ctx.db.get(a.groupId);
      if (row === null || row.dekVersion !== a.dekVersion) return false;
      const existing = await roomFor(ctx, row, a.name);
      await writeSecret(ctx, row, existing, a.name, a.ciphertext, a.hint);
      return true;
    }),
});

/** Deletes a secret (no key needed, so any keyring); false when there was none. */
const deleteSecret = mutation({
  args: secretArgs,
  returns: v.boolean(),
  handler: (ctx, a) =>
    boundary(async () => {
      assertSecretRef(a);
      const row = await findGroup(ctx, a.tenant, a.group);
      if (row === null) return false;
      const secret = await findSecret(ctx, row._id, a.name);
      if (secret === null) return false;
      await ctx.db.delete(secret._id);
      await ctx.db.patch(row._id, {
        revision: row.revision + 1,
        secretCount: Math.max(0, row.secretCount - 1),
        updatedAt: Date.now(),
      });
      await recordEvent(ctx, {
        kind: "delete",
        ...groupFieldsOf(row),
        name: a.name,
      });
      return true;
    }),
});

export { deleteSecret as delete };

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/**
 * A secret's value from a query or mutation, or `not_found`. A group whose
 * provider is not `inTransaction` is `wrong_context`, before any crypto.
 */
export const get = query({
  args: secretArgs,
  returns: vGetResult,
  handler: (ctx, a) =>
    boundary(async (): Promise<GetResult> => {
      assertSecretRef(a);
      const row = await findGroup(ctx, a.tenant, a.group);
      if (row === null) return NOT_FOUND;
      transactionProvider(row);
      const secret = await findSecret(ctx, row._id, a.name);
      if (secret === null) return NOT_FOUND;
      const value = await withDek(await dekInTransaction(row), (dek) =>
        openSecret(dek, row, secret),
      );
      return { ok: true, value, updatedAt: secret.updatedAt };
    }),
});

/** A secret's value from an action, for any keyring, or `not_found`. */
export const getAction = action({
  args: { ...configArgs, ...secretArgs },
  returns: vGetResult,
  handler: (ctx, a) =>
    boundary(async (): Promise<GetResult> => {
      assertSecretRef(a);
      const found = await ctx.runQuery(internal.secrets.load, {
        ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
        group: a.group,
        name: a.name,
      });
      if (found === null) return NOT_FOUND;
      const value = await withDek(
        await dekInAction(ctx, a.config, found.group),
        (dek) => openSecret(dek, found.group, found.secret),
      );
      return { ok: true, value, updatedAt: found.secret.updatedAt };
    }),
});

/** A secret and its group's row, for an action; null when either is missing. */
export const load = internalQuery({
  args: secretArgs,
  handler: async (ctx, a) => {
    const group = await findGroup(ctx, a.tenant, a.group);
    if (group === null) return null;
    const secret = await findSecret(ctx, group._id, a.name);
    if (secret === null) return null;
    return { group, secret };
  },
});

/** A group's secret names, hints and times, by name; never values. */
export const list = query({
  args: groupArgs,
  returns: v.array(vListedSecret),
  handler: (ctx, a) =>
    boundary(async (): Promise<ListedSecret[]> => {
      assertGroupRef(a);
      const row = await findGroup(ctx, a.tenant, a.group);
      if (row === null) return [];
      const secrets = await ctx.db
        .query("secrets")
        .withIndex("by_group_name", (q) => q.eq("groupId", row._id))
        .take(MAX_SECRETS_PER_GROUP);
      return secrets.map((s) => ({
        name: s.name,
        ...(s.hint === undefined ? {} : { hint: s.hint }),
        createdAt: s.createdAt,
        updatedAt: s.updatedAt,
      }));
    }),
});
