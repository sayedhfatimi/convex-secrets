import {
  type GenericActionCtx,
  type GenericMutationCtx,
  type GenericQueryCtx,
  internalActionGeneric,
  internalMutationGeneric,
  internalQueryGeneric,
} from "convex/server";
import { script } from "./script.js";

/**
 * Stands in for an app action: runs whatever the test set in `script.act`
 * with a real action ctx (`createFunctionHandle` needs a live function).
 */
export const run = internalActionGeneric({
  args: {},
  handler: async (ctx: GenericActionCtx<never>) => await script.act(ctx),
});

/** Stands in for an app mutation: runs `script.mutate` with a real mutation ctx. */
export const mutate = internalMutationGeneric({
  args: {},
  handler: async (ctx: GenericMutationCtx<never>) => await script.mutate(ctx),
});

/** Stands in for an app query: runs `script.read` with a real query ctx. */
export const read = internalQueryGeneric({
  args: {},
  handler: async (ctx: GenericQueryCtx<never>) => await script.read(ctx),
});
