import type { SecretsEvent } from "../shared/types.js";
import type { MutationCtx } from "./_generated/server.js";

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
