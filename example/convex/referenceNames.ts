// Follows convex-fleet 0.6.0 (example/convex/referenceNames.ts), same
// author, Apache-2.0.
import type {
  GenericActionCtx,
  GenericDataModel,
  GenericMutationCtx,
  GenericQueryCtx,
} from "convex/server";
import type { Secrets, SecretsOptions } from "../../src/client/index.js";

/**
 * The public names the API reference must document. `reference.test.ts` checks
 * each has a heading in `docs/reference/`; the assertions at the bottom make
 * `tsc` fail when one of these lists drifts from the class or the options type.
 * This file holds only constants and types, no Convex functions.
 */

/** Every key of `Secrets`, including the public `component` and `options`. */
export const SECRETS_MEMBERS = [
  "component",
  "options",
  "createGroup",
  "put",
  "get",
  "getOrThrow",
  "list",
  "delete",
  "deleteGroup",
  "releaseKey",
  "sealed",
  "rotateKek",
  "rotateGroup",
  "moveGroup",
  "job",
  "check",
  "events",
  "pruneEvents",
] as const;

/** Every key of `SecretsOptions`, documented as `options.<key>`. */
export const OPTIONS = ["keyrings", "testEndpoints"] as const;

/**
 * Which `ctx` each method of `Secrets` accepts, worded as the overview's table
 * in `docs/reference/README.md` words it. `reference.test.ts` checks the table
 * matches this; the assertions at the bottom make `tsc` fail when a label no
 * longer matches the method's real first parameter, or a method is missing.
 */
export const CONTEXTS = {
  createGroup: "action only",
  put: "mutation or action",
  get: "query, mutation or action",
  getOrThrow: "query, mutation or action",
  list: "query, mutation or action",
  delete: "mutation or action",
  deleteGroup: "mutation or action",
  releaseKey: "action only",
  sealed: "query, mutation or action",
  rotateKek: "mutation or action",
  rotateGroup: "action only",
  moveGroup: "action only",
  job: "query, mutation or action",
  check: "action only",
  events: "query, mutation or action",
  pruneEvents: "mutation or action",
} as const;

export type Equals<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
    ? true
    : false;
export type Expect<T extends true> = T;

export type _members = Expect<
  Equals<keyof Secrets, (typeof SECRETS_MEMBERS)[number]>
>;
export type _options = Expect<
  Equals<keyof SecretsOptions, (typeof OPTIONS)[number]>
>;

/** Every callable member of `Secrets`. */
type CallableMember = Exclude<keyof Secrets, "component" | "options">;

/** Whether `F`'s first parameter accepts a real Convex context `C`. */
type Accepts<F, C> = F extends (ctx: infer P, ...rest: never[]) => unknown
  ? [C] extends [P]
    ? true
    : false
  : false;

type Q = GenericQueryCtx<GenericDataModel>;
type M = GenericMutationCtx<GenericDataModel>;
type A = GenericActionCtx<GenericDataModel>;

/** The table's wording for what `F` accepts; `never` for any other mix. */
type ContextLabel<F> = [Accepts<F, Q>, Accepts<F, M>, Accepts<F, A>] extends [
  true,
  true,
  true,
]
  ? "query, mutation or action"
  : [Accepts<F, Q>, Accepts<F, M>, Accepts<F, A>] extends [false, true, true]
    ? "mutation or action"
    : [Accepts<F, Q>, Accepts<F, M>, Accepts<F, A>] extends [false, false, true]
      ? "action only"
      : never;

export type _contextKeys = Expect<
  Equals<keyof typeof CONTEXTS, CallableMember>
>;
export type _contexts = Expect<
  Equals<
    typeof CONTEXTS,
    { readonly [K in keyof typeof CONTEXTS]: ContextLabel<Secrets[K]> }
  >
>;
