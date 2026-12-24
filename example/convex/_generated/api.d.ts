/* eslint-disable */
/**
 * Generated `api` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type * as credentials from "../credentials.js";
import type * as crons from "../crons.js";
import type * as docsTesting from "../docsTesting.js";
import type * as readmeExamples from "../readmeExamples.js";
import type * as referenceNames from "../referenceNames.js";
import type * as referenceSignatures from "../referenceSignatures.js";
import type * as probes from "../probes.js";
import type * as secrets from "../secrets.js";
import type * as usage from "../usage.js";

import type {
  ApiFromModules,
  FilterApi,
  FunctionReference,
} from "convex/server";

declare const fullApi: ApiFromModules<{
  credentials: typeof credentials;
  crons: typeof crons;
  docsTesting: typeof docsTesting;
  readmeExamples: typeof readmeExamples;
  referenceNames: typeof referenceNames;
  referenceSignatures: typeof referenceSignatures;
  probes: typeof probes;
  secrets: typeof secrets;
  usage: typeof usage;
}>;

/**
 * A utility for referencing Convex functions in your app's public API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = api.myModule.myFunction;
 * ```
 */
export declare const api: FilterApi<
  typeof fullApi,
  FunctionReference<any, "public">
>;

/**
 * A utility for referencing Convex functions in your app's internal API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = internal.myModule.myFunction;
 * ```
 */
export declare const internal: FilterApi<
  typeof fullApi,
  FunctionReference<any, "internal">
>;

export declare const components: {
  secrets: import("../../../src/component/_generated/component.js").ComponentApi<"secrets">;
};
