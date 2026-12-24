import { defineApp } from "convex/server";
import { v } from "convex/values";
import secrets from "../../../src/component/convex.config.js";

/**
 * Task 14's live-test app: the component, mounted once from this repo's
 * source, on the throwaway `convex-secrets-livetest` dev deployment (and on
 * a local backend to rehearse). Deployed from `test/live` (its own
 * `convex.json`), so the repo's functions dir stays `example/convex`.
 *
 * `SECRETS_KEKS` is optional and bound, as the example does: it holds the
 * `lt-env` keyring's KEK, set by the orchestrator, never printed.
 */
const app = defineApp({ env: { SECRETS_KEKS: v.optional(v.string()) } });
app.use(secrets, { env: { SECRETS_KEKS: app.env.SECRETS_KEKS } });

export default app;
