import { defineApp } from "convex/server";
import { v } from "convex/values";
import secrets from "../../src/component/convex.config.js";

// The app declares the variable too, and binds it rather than passing a
// literal. Optional on both sides: an app with only KMS keyrings leaves it unset.
const app = defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } });
app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } });

export default app;
