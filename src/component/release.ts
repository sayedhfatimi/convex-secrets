import { v } from "convex/values";
import { toBase64 } from "../crypto/bytes.js";
import { FORMAT_VERSION } from "../crypto/envelope.js";
import { providerFor } from "../providers/registry.js";
import type { ProviderContext } from "../providers/types.js";
import { SecretsError } from "../shared/errors.js";
import { identifierProblem } from "../shared/names.js";
import {
  MAX_SECRETS_PER_GROUP,
  type ReleasedKey,
  type SealedGroup,
} from "../shared/types.js";
import { vReleasedKey, vSealedGroup } from "../shared/validators.js";
import { internal } from "./_generated/api.js";
import { action, internalMutation, query } from "./_generated/server.js";
import { recordEvent } from "./events.js";
import {
  actionContext,
  assertGroupRef,
  bindingOf,
  boundary,
  configArgs,
  declaredFor,
  describeGroup,
  findGroup,
  groupArgs,
  groupFields,
  groupFieldsOf,
  wrappedOf,
} from "./groups.js";

/**
 * Releasing a group's DEK to a trusted worker, and the sealed records the
 * worker opens with it (`openSealed` in the `./envelope` entry). A release
 * leaves the component's protection, so only a keyring declared
 * `releasable` allows one, and each is recorded with its purpose.
 */

/**
 * The provider context for a release: the keyring's own, except that the
 * credentials callback is asked with purpose `release` where the provider
 * unwraps (so the app can tell a release from a read).
 */
function releaseContext(pc: ProviderContext): ProviderContext {
  const asked = pc.credentials;
  if (asked === undefined) return pc;
  return {
    ...pc,
    credentials: (purpose, key, tenant) =>
      asked(purpose === "unwrap" ? "release" : purpose, key, tenant),
  };
}

/**
 * The group's DEK and its version, for a worker: `release_refused` unless
 * the group's keyring is declared `releasable`, `not_found` for a missing
 * group. Records `key_released` with `purpose` (1–128 printable characters)
 * once the key is unwrapped.
 */
export const releaseKey = action({
  args: { ...configArgs, ...groupArgs, purpose: v.string() },
  returns: vReleasedKey,
  handler: (ctx, a) =>
    boundary(async (): Promise<ReleasedKey> => {
      assertGroupRef(a);
      const problem = identifierProblem("a release purpose", a.purpose);
      if (problem !== null) {
        throw new SecretsError("invalid_argument", problem, groupFields(a));
      }
      const row = await ctx.runQuery(internal.groups.load, {
        ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
        group: a.group,
      });
      if (row === null) {
        throw new SecretsError(
          "not_found",
          `${describeGroup(a)} does not exist`,
          groupFields(a),
        );
      }
      const decl = declaredFor(a.config, row.keyring, row.kek.kind, row);
      if (decl.releasable !== true) {
        throw new SecretsError(
          "release_refused",
          `keyring "${row.keyring}" is not releasable: declare it with releasable: true to release the key of ${describeGroup(row)}`,
          groupFields(row),
        );
      }
      const pc = actionContext(ctx, a.config, row.keyring, row.kek.kind, row);
      const dek = await providerFor(row.kek.kind).unwrap(
        releaseContext(pc),
        bindingOf(row),
        wrappedOf(row),
      );
      try {
        await ctx.runMutation(internal.release.released, {
          ...groupFieldsOf(row),
          purpose: a.purpose,
        });
        return {
          dek: toBase64(dek),
          dekVersion: row.dekVersion,
          formatVersion: FORMAT_VERSION,
        };
      } finally {
        dek.fill(0);
      }
    }),
});

/** Records a release: where and why, never the key. */
export const released = internalMutation({
  args: {
    tenant: v.optional(v.string()),
    group: v.string(),
    keyring: v.string(),
    purpose: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, a) => {
    await recordEvent(ctx, { kind: "key_released", ...a });
    return null;
  },
});

/**
 * The group's ciphertexts, by name, with its DEK and format versions, for
 * a worker holding its released key; null for a missing group. No crypto,
 * so any keyring, from a query; never plaintext.
 */
export const sealed = query({
  args: groupArgs,
  returns: v.union(vSealedGroup, v.null()),
  handler: (ctx, a) =>
    boundary(async (): Promise<SealedGroup | null> => {
      assertGroupRef(a);
      const row = await findGroup(ctx, a.tenant, a.group);
      if (row === null) return null;
      const secrets = await ctx.db
        .query("secrets")
        .withIndex("by_group_name", (q) => q.eq("groupId", row._id))
        .take(MAX_SECRETS_PER_GROUP);
      return {
        ...(row.tenant === undefined ? {} : { tenant: row.tenant }),
        group: row.group,
        formatVersion: FORMAT_VERSION,
        dekVersion: row.dekVersion,
        secrets: secrets.map((s) => ({
          name: s.name,
          ciphertext: s.ciphertext,
          updatedAt: s.updatedAt,
        })),
      };
    }),
});
