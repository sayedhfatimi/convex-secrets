import { defineComponent } from "convex/server";
import { v } from "convex/values";

// `SECRETS_KEKS` is optional: an app whose keyrings are all KMS never sets it.
const component = defineComponent("secrets", {
  env: { SECRETS_KEKS: v.optional(v.string()) },
});

export default component;
