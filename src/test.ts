/// <reference types="vite/client" />
import type { GenericSchema, SchemaDefinition } from "convex/server";
import type { TestConvex } from "convex-test";
import type { ComponentApi } from "./component/_generated/component.js";
import schema from "./component/schema.js";

/**
 * The in-memory AWS KMS, for a consumer's `convex-test` suite:
 * `registerProvider("aws-kms", fakeKmsProvider(createFakeKms()))` makes every
 * KMS call go to the fake (this module shares its provider registry with the
 * component modules `register` loads); `resetProviders()` puts the built-in
 * providers back.
 */
export {
  createFakeKms,
  type FakeKms,
  type FakeKmsCall,
  type FakeKmsOptions,
  fakeKmsProvider,
} from "./providers/fake-kms.js";
export { registerProvider, resetProviders } from "./providers/registry.js";

const modules = import.meta.glob("./component/**/*.ts");

/**
 * Register the component.
 * @param t - The test convex instance, e.g. from calling `convexTest`.
 * @param name - The name of the component, as registered in convex.config.ts.
 * @returns a component api to test via ctx.runMutation.
 */
export function register(
  t: TestConvex<SchemaDefinition<GenericSchema, boolean>>,
  name: string = "secrets",
) {
  return t.registerComponent(name, schema, modules) as unknown as ComponentApi;
}
export default { register, schema, modules };
