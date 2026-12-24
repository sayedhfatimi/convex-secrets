import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";
import {
  eventFields,
  vKekRef,
  vSecretsConfig,
  vUnavailableGroup,
} from "../shared/validators.js";

export default defineSchema({
  /** The app's config, recorded by hash (built by the client). */
  configs: defineTable({
    hash: v.string(),
    config: vSecretsConfig,
  }).index("by_hash", ["hash"]),

  /** One row a group: its wrapped DEK and what wrapped it. */
  groups: defineTable({
    tenant: v.optional(v.string()),
    group: v.string(),
    keyring: v.string(),
    dekVersion: v.number(),
    /** Increments on every put, delete, DEK rotation and move. */
    revision: v.number(),
    /** Kept with the group so the cap needs no count. */
    secretCount: v.number(),
    wrappedDek: v.string(),
    kek: vKekRef,
    createdAt: v.number(),
    updatedAt: v.number(),
  })
    .index("by_tenant_group", ["tenant", "group"])
    // Never `_creationTime` in an index (the backend refuses the push);
    // pages come in creation order anyway.
    .index("by_keyring", ["keyring"]),

  /** One row a secret: its ciphertext under the group's DEK. */
  secrets: defineTable({
    groupId: v.id("groups"),
    name: v.string(),
    ciphertext: v.string(),
    hint: v.optional(v.string()),
    createdAt: v.number(),
    updatedAt: v.number(),
  }).index("by_group_name", ["groupId", "name"]),

  /** Changes and releases, never values. */
  events: defineTable(eventFields)
    .index("by_at", ["at"])
    .index("by_tenant_at", ["tenant", "at"])
    .index("by_tenant_group_at", ["tenant", "group", "at"]),

  /**
   * When the deployment first saw each key a keyring was declared with
   * (`keyringTarget`): by a group's creation, a `rotateKek`, or a rotation
   * or move under it, each once it passed the staleness check. One row a
   * keyring and key.
   */
  keySeen: defineTable({
    keyring: v.string(),
    target: v.string(),
    at: v.number(),
  }).index("by_keyring_target", ["keyring", "target"]),

  /** KEK rotation jobs, one unfinished job a keyring. */
  jobs: defineTable({
    kind: v.literal("rotateKek"),
    keyring: v.string(),
    configHash: v.string(),
    cursor: v.optional(v.string()),
    done: v.number(),
    /** The first `MAX_UNAVAILABLE_LISTED`. */
    unavailable: v.array(vUnavailableGroup),
    unavailableCount: v.number(),
    error: v.optional(v.string()),
    finished: v.boolean(),
    startedAt: v.number(),
    /**
     * When the job took its current config: its start, or its last resume
     * (`startedAt` stays the first start). Absent on a job from before it
     * was kept: `startedAt` then.
     */
    configAt: v.optional(v.number()),
    /**
     * Counts the job's resumes: each starts it over as a new run, and a
     * page of an earlier run writes nothing more. Absent on a job from
     * before it was kept: 0 then.
     */
    run: v.optional(v.number()),
    finishedAt: v.optional(v.number()),
  }).index("by_keyring_finished", ["keyring", "finished"]),
});
