import { v } from "convex/values";
import { query } from "./_generated/server.js";

/** Answers when the component is mounted and reachable. */
export const ping = query({
  args: {},
  returns: v.string(),
  handler: async () => "ok",
});
