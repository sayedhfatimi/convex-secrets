import { v } from "convex/values";
import { toConvexError } from "../shared/convexErrors.js";
import { SecretsError } from "../shared/errors.js";
import { assertGroupName, assertTenant } from "../shared/names.js";
import {
  type EventsPage,
  MAX_BATCH,
  type SecretsEvent,
} from "../shared/types.js";
import { vEventsPage } from "../shared/validators.js";
import type { Doc } from "./_generated/dataModel.js";
import { type MutationCtx, mutation, query } from "./_generated/server.js";

/** The events a page holds when `limit` isn't given, and the most it may ask for. */
const DEFAULT_PAGE = 50;
const MAX_PAGE = 200;

/**
 * Records a change: what happened and where (tenant, group, name, keyring,
 * purpose), stamped now. Identifiers only: a caller never passes a value,
 * and the event has no field for one. Run by every mutation that changes
 * state.
 */
export async function recordEvent(
  ctx: MutationCtx,
  e: Omit<SecretsEvent, "at">,
): Promise<void> {
  const row: SecretsEvent = { at: Date.now(), kind: e.kind };
  // Only the fields given, and only the known ones.
  if (e.tenant !== undefined) row.tenant = e.tenant;
  if (e.group !== undefined) row.group = e.group;
  if (e.name !== undefined) row.name = e.name;
  if (e.keyring !== undefined) row.keyring = e.keyring;
  if (e.purpose !== undefined) row.purpose = e.purpose;
  await ctx.db.insert("events", row);
}

function invalid(message: string): never {
  throw toConvexError(new SecretsError("invalid_argument", message));
}

/** A name check's `SecretsError`, as it crosses the component boundary. */
function checked(check: () => void): void {
  try {
    check();
  } catch (e) {
    if (e instanceof SecretsError) throw toConvexError(e);
    throw e;
  }
}

/** The public event: the stored row without its document fields. */
const toEvent = ({
  _id,
  _creationTime,
  ...event
}: Doc<"events">): SecretsEvent => event;

/**
 * Events, newest first, a page at a time: everyone's, a tenant's, or a
 * group's. A group given without a tenant is the single-tenant group of that
 * name. `limit` is 1 to 200 (default 50). For the next page, pass a cursor back
 * only with the same tenant/group filter that produced it; using it with
 * another filter is not supported.
 */
export const events = query({
  args: {
    cursor: v.optional(v.string()),
    limit: v.optional(v.number()),
    tenant: v.optional(v.string()),
    group: v.optional(v.string()),
  },
  returns: vEventsPage,
  handler: async (ctx, a): Promise<EventsPage> => {
    const { tenant, group, limit = DEFAULT_PAGE } = a;
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_PAGE) {
      invalid(`limit must be a whole number from 1 to ${MAX_PAGE}`);
    }
    checked(() => {
      if (tenant !== undefined) assertTenant(tenant);
      if (group !== undefined) assertGroupName(group);
    });
    const table = ctx.db.query("events");
    const range =
      group !== undefined
        ? table.withIndex("by_tenant_group_at", (q) =>
            q.eq("tenant", tenant).eq("group", group),
          )
        : tenant !== undefined
          ? table.withIndex("by_tenant_at", (q) => q.eq("tenant", tenant))
          : table.withIndex("by_at");
    const got = await range
      .order("desc")
      .paginate({ numItems: limit, cursor: a.cursor ?? null });
    return {
      page: got.page.map(toEvent),
      cursor: got.continueCursor,
      isDone: got.isDone,
    };
  },
});

/**
 * Deletes events older than `before`, oldest first, at most `MAX_BATCH` a
 * call; `more` when some remain. Nothing prunes on its own: the app calls
 * this on its own schedule.
 */
export const pruneEvents = mutation({
  args: { before: v.number() },
  returns: v.object({ deleted: v.number(), more: v.boolean() }),
  handler: async (ctx, { before }) => {
    if (Number.isNaN(before)) invalid("before must be a time in milliseconds");
    const old = await ctx.db
      .query("events")
      .withIndex("by_at", (q) => q.lt("at", before))
      .take(MAX_BATCH + 1);
    const batch = old.slice(0, MAX_BATCH);
    for (const row of batch) await ctx.db.delete(row._id);
    return { deleted: batch.length, more: old.length > MAX_BATCH };
  },
});
