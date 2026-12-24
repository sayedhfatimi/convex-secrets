import { v } from "convex/values";
import {
  awsEnvCredentials,
  type Credentials,
  credentialsArgs,
} from "../../../src/client/index.js";
import { internal } from "./_generated/api";
import { internalAction, internalMutation } from "./_generated/server";

/** The deployment's AWS key, by variable name (values never in code or output). */
const NAMES = {
  accessKeyId: "LIVETEST_AWS_ACCESS_KEY_ID",
  secretAccessKey: "LIVETEST_AWS_SECRET_ACCESS_KEY",
} as const;

/**
 * The credentials callback most keyrings use: the shipped
 * `awsEnvCredentials`, reading the AWS key from the deployment's
 * environment on each call.
 */
export const aws = awsEnvCredentials(NAMES);

/**
 * The same key, from an action that first records the call (keyring,
 * tenant, purpose, key ARN: never the key) in `kmsCalls`. Step 4's keyrings
 * use it, so the step can report which KMS operations a rotation or a move
 * asked for (`rewrap` is `ReEncrypt`; `unwrap` then `wrap` is `Decrypt` then
 * `Encrypt`) and under which key a read unwraps (the ARN stored with the
 * group).
 */
export const recorded = internalAction({
  args: credentialsArgs,
  returns: v.union(
    v.object({ accessKeyId: v.string(), secretAccessKey: v.string() }),
    v.null(),
  ),
  handler: async (ctx, a): Promise<Credentials | null> => {
    await ctx.runMutation(internal.credentials.record, {
      at: Date.now(),
      keyring: a.keyring,
      ...(a.tenant === undefined ? {} : { tenant: a.tenant }),
      purpose: a.purpose,
      keyArn: a.keyArn,
    });
    const accessKeyId = process.env[NAMES.accessKeyId] || undefined;
    const secretAccessKey = process.env[NAMES.secretAccessKey] || undefined;
    if (accessKeyId === undefined || secretAccessKey === undefined) return null;
    return { accessKeyId, secretAccessKey };
  },
});

export const record = internalMutation({
  args: {
    at: v.number(),
    keyring: v.string(),
    tenant: v.optional(v.string()),
    purpose: v.string(),
    keyArn: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, a) => {
    await ctx.db.insert("kmsCalls", a);
    return null;
  },
});
