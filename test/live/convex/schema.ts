import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

/**
 * The live app's own tables. Neither holds a value, a key or a credential.
 *
 * - `expected`: each test secret's SHA-256 (hex), so a later call (a
 *   rotation's read-back, the release script) can compare without the value.
 * - `kmsCalls`: each call of the recording credentials callback
 *   (`credentials.recorded`): keyring, tenant, purpose and key ARN, so a
 *   step can show which KMS operations a rotation or move asked for.
 */
export default defineSchema({
  expected: defineTable({
    tenant: v.optional(v.string()),
    group: v.string(),
    name: v.string(),
    sha256: v.string(),
  }).index("by_group", ["group"]),
  kmsCalls: defineTable({
    at: v.number(),
    keyring: v.string(),
    tenant: v.optional(v.string()),
    purpose: v.string(),
    keyArn: v.string(),
  }).index("by_keyring_at", ["keyring", "at"]),
});
