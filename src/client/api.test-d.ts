import type {
  FunctionReference,
  GenericActionCtx,
  GenericDataModel,
  GenericMutationCtx,
  GenericQueryCtx,
} from "convex/server";
import type { Infer } from "convex/values";
import { describe, expectTypeOf, test } from "vitest";
import type { KeyringConfig } from "../shared/types.js";
import type {
  vCheckReport,
  vGetResult,
  vJobStatus,
  vKeyringConfig,
  vListedSecret,
  vReleasedKey,
  vSealedGroup,
  vSecretsEvent,
} from "../shared/validators.js";
import type {
  CheckReport,
  Credentials,
  CredentialsArgs,
  CredentialsHandle,
  credentialsArgs,
  GetResult,
  JobStatus,
  ListedSecret,
  ReleasedKey,
  SealedGroup,
  Secrets,
  SecretsEvent,
  SecretsOptions,
} from "./index.js";

type Q = GenericQueryCtx<GenericDataModel>;
type M = GenericMutationCtx<GenericDataModel>;
type A = GenericActionCtx<GenericDataModel>;
declare const secrets: Secrets;
declare const q: Q;
declare const m: M;
declare const a: A;

describe("contexts", () => {
  test("createGroup with a query ctx is a type error", () => {
    // @ts-expect-error a query ctx can't create a group
    void secrets.createGroup(q, { group: "g", keyring: "app" });
    // @ts-expect-error nor can a mutation ctx
    void secrets.createGroup(m, { group: "g", keyring: "app" });
    void secrets.createGroup(a, { group: "g", keyring: "app" });
  });

  // One call per method: a loop over method names would make `CtxOf` a
  // union, infer the narrowest ctx, and leave negative checks vacuous.
  test("action-only methods refuse query and mutation contexts", () => {
    const g = { group: "g" };
    // @ts-expect-error query ctx
    void secrets.releaseKey(q, { ...g, purpose: "bot" });
    // @ts-expect-error mutation ctx
    void secrets.releaseKey(m, { ...g, purpose: "bot" });
    void secrets.releaseKey(a, { ...g, purpose: "bot" });
    // @ts-expect-error query ctx
    void secrets.rotateGroup(q, g);
    // @ts-expect-error mutation ctx
    void secrets.rotateGroup(m, g);
    void secrets.rotateGroup(a, g);
    // @ts-expect-error query ctx
    void secrets.moveGroup(q, { ...g, to: "users" });
    // @ts-expect-error mutation ctx
    void secrets.moveGroup(m, { ...g, to: "users" });
    void secrets.moveGroup(a, { ...g, to: "users" });
    // @ts-expect-error query ctx
    void secrets.check(q, {});
    // @ts-expect-error mutation ctx
    void secrets.check(m, {});
    void secrets.check(a, {});
  });

  test("writes refuse a query ctx", () => {
    const ref = { group: "g", name: "n" };
    // @ts-expect-error query ctx
    void secrets.put(q, { ...ref, value: "v" });
    void secrets.put(m, { ...ref, value: "v" });
    void secrets.put(a, { ...ref, value: "v" });
    // @ts-expect-error query ctx
    void secrets.delete(q, ref);
    void secrets.delete(m, ref);
    void secrets.delete(a, ref);
    // @ts-expect-error query ctx
    void secrets.deleteGroup(q, { group: "g" });
    void secrets.deleteGroup(m, { group: "g" });
    void secrets.deleteGroup(a, { group: "g" });
    // @ts-expect-error query ctx
    void secrets.rotateKek(q, { keyring: "app" });
    void secrets.rotateKek(m, { keyring: "app" });
    void secrets.rotateKek(a, { keyring: "app" });
    // @ts-expect-error query ctx
    void secrets.pruneEvents(q, { before: 0 });
    void secrets.pruneEvents(m, { before: 0 });
    void secrets.pruneEvents(a, { before: 0 });
  });

  test("reads take any ctx", () => {
    const ref = { group: "g", name: "n" };
    for (const ctx of [q, m, a]) {
      void secrets.get(ctx, ref);
      void secrets.getOrThrow(ctx, ref);
      void secrets.list(ctx, { group: "g" });
      void secrets.sealed(ctx, { group: "g" });
      void secrets.job(ctx, { jobId: "j" });
      void secrets.events(ctx, {});
    }
  });
});

describe("results", () => {
  test("createGroup returns whether it created the group", () => {
    expectTypeOf(
      secrets.createGroup(a, { group: "g", keyring: "app" }),
    ).toEqualTypeOf<Promise<{ created: boolean; dekVersion: number }>>();
  });

  test("get returns GetResult", () => {
    expectTypeOf(secrets.get(q, { group: "g", name: "n" })).toEqualTypeOf<
      Promise<GetResult>
    >();
    expectTypeOf(
      secrets.getOrThrow(q, { group: "g", name: "n" }),
    ).toEqualTypeOf<Promise<string>>();
    expectTypeOf(secrets.list(q, { group: "g" })).toEqualTypeOf<
      Promise<ListedSecret[]>
    >();
    expectTypeOf(secrets.sealed(q, { group: "g" })).toEqualTypeOf<
      Promise<SealedGroup | null>
    >();
    expectTypeOf(
      secrets.releaseKey(a, { group: "g", purpose: "bot" }),
    ).toEqualTypeOf<Promise<ReleasedKey>>();
    expectTypeOf(secrets.check(a, {})).toEqualTypeOf<Promise<CheckReport>>();
    expectTypeOf(secrets.job(q, { jobId: "j" })).toEqualTypeOf<
      Promise<JobStatus | null>
    >();
    const got = {} as GetResult;
    if (got.ok) expectTypeOf(got.value).toBeString();
    else expectTypeOf(got.reason).toEqualTypeOf<"not_found">();
  });

  test("validators match the types", () => {
    expectTypeOf<Infer<typeof vGetResult>>().toEqualTypeOf<GetResult>();
    expectTypeOf<Infer<typeof vListedSecret>>().toEqualTypeOf<ListedSecret>();
    expectTypeOf<Infer<typeof vSealedGroup>>().toEqualTypeOf<SealedGroup>();
    expectTypeOf<Infer<typeof vReleasedKey>>().toEqualTypeOf<ReleasedKey>();
    expectTypeOf<Infer<typeof vSecretsEvent>>().toEqualTypeOf<SecretsEvent>();
    expectTypeOf<Infer<typeof vJobStatus>>().toEqualTypeOf<JobStatus>();
    expectTypeOf<Infer<typeof vCheckReport>>().toEqualTypeOf<CheckReport>();
    expectTypeOf<Infer<typeof vKeyringConfig>>().toEqualTypeOf<KeyringConfig>();
  });
});

describe("declarations", () => {
  type Cb<K extends "query" | "action"> = FunctionReference<
    K,
    "internal",
    CredentialsArgs,
    Credentials | null
  >;

  test("credentials handle is a query or an action, never both", () => {
    const qh = {} as Cb<"query">;
    const ah = {} as Cb<"action">;
    const keyId =
      "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    const ok: SecretsOptions = {
      keyrings: {
        app: { kek: "env" },
        users: {
          kek: "aws-kms",
          keyId,
          credentials: { query: qh },
          context: { instance: "pub_1" },
        },
        orgs: {
          kek: "aws-kms",
          keyId,
          credentials: { action: ah },
          releasable: true,
        },
      },
    };
    void ok;
    expectTypeOf<{ query: Cb<"query"> }>().toExtend<CredentialsHandle>();
    expectTypeOf<{ action: Cb<"action"> }>().toExtend<CredentialsHandle>();
    // both kinds at once
    expectTypeOf<{
      query: Cb<"query">;
      action: Cb<"action">;
    }>().not.toExtend<CredentialsHandle>();
    // an action handle given as a query, or neither
    expectTypeOf<{ query: Cb<"action"> }>().not.toExtend<CredentialsHandle>();
    expectTypeOf<{ action: Cb<"query"> }>().not.toExtend<CredentialsHandle>();
    expectTypeOf<Record<string, never>>().not.toExtend<CredentialsHandle>();
  });

  test("credentialsArgs validates CredentialsArgs", () => {
    type Args = {
      [K in keyof typeof credentialsArgs]: Infer<(typeof credentialsArgs)[K]>;
    };
    expectTypeOf<Args["purpose"]>().toEqualTypeOf<CredentialsArgs["purpose"]>();
    expectTypeOf<Args["keyArn"]>().toEqualTypeOf<string>();
    expectTypeOf<Args["tenant"]>().toEqualTypeOf<string | undefined>();
  });
});
