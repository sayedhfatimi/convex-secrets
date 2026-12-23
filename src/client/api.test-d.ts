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
type CtxOf<K extends keyof Secrets> = Secrets[K] extends (
  ctx: infer C,
  ...rest: never[]
) => unknown
  ? C
  : never;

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

  test("action-only methods refuse query and mutation contexts", () => {
    expectTypeOf<A>().toExtend<CtxOf<"createGroup">>();
    expectTypeOf<Q>().not.toExtend<CtxOf<"createGroup">>();
    expectTypeOf<M>().not.toExtend<CtxOf<"createGroup">>();
    for (const k of [
      "releaseKey",
      "rotateGroup",
      "moveGroup",
      "check",
    ] as const) {
      expectTypeOf<A>().toExtend<CtxOf<typeof k>>();
      expectTypeOf<Q>().not.toExtend<CtxOf<typeof k>>();
      expectTypeOf<M>().not.toExtend<CtxOf<typeof k>>();
    }
  });

  test("reads take any ctx; writes a mutation or action ctx", () => {
    for (const k of [
      "get",
      "getOrThrow",
      "list",
      "sealed",
      "job",
      "events",
    ] as const) {
      expectTypeOf<Q>().toExtend<CtxOf<typeof k>>();
      expectTypeOf<M>().toExtend<CtxOf<typeof k>>();
      expectTypeOf<A>().toExtend<CtxOf<typeof k>>();
    }
    for (const k of [
      "put",
      "delete",
      "deleteGroup",
      "rotateKek",
      "pruneEvents",
    ] as const) {
      expectTypeOf<Q>().not.toExtend<CtxOf<typeof k>>();
      expectTypeOf<M>().toExtend<CtxOf<typeof k>>();
      expectTypeOf<A>().toExtend<CtxOf<typeof k>>();
    }
  });
});

describe("results", () => {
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
