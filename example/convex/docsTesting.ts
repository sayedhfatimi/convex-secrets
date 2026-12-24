/**
 * Test-only wrappers for `readmeExamples.test.ts`: they run the docs'
 * plain helpers (which take a ctx) from an action or a query, and read
 * what the samples wrote. No docs sample is copied from here; nothing in
 * the app calls them.
 */
import { v } from "convex/values";
import type {
  EventsPage,
  ReleasedKey,
  SealedGroup,
} from "../../src/client/index.js";
import { internalAction, internalQuery } from "./_generated/server";
import { hetznerToken, resendApiKey } from "./readmeExamples";
import { secretsFor } from "./secrets";

export const readSettingInAction = internalAction({
  args: { name: v.string() },
  handler: async (ctx, { name }): Promise<string> =>
    await secretsFor().getOrThrow(ctx, { group: "app:settings", name }),
});

export const readResendKey = internalAction({
  args: {},
  handler: async (ctx): Promise<string> => await resendApiKey(ctx),
});

export const readHetznerToken = internalAction({
  args: { tenant: v.string() },
  handler: async (ctx, { tenant }): Promise<string | null> =>
    await hetznerToken(ctx, tenant),
});

export const recentHistory = internalQuery({
  args: {},
  handler: async (ctx): Promise<EventsPage> =>
    await secretsFor().events(ctx, {}),
});

export const releaseForTest = internalAction({
  args: { group: v.string() },
  handler: async (
    ctx,
    { group },
  ): Promise<{ key: ReleasedKey; sealed: SealedGroup | null }> => {
    const secrets = secretsFor();
    const key = await secrets.releaseKey(ctx, { group, purpose: "test" });
    return { key, sealed: await secrets.sealed(ctx, { group }) };
  },
});
