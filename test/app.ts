/// <reference types="vite/client" />
import {
  type FunctionReference,
  type GenericActionCtx,
  makeFunctionReference,
} from "convex/server";
import { convexTest } from "convex-test";
import type { CredentialsHandle } from "../src/shared/convexTypes.js";
import { register } from "../src/test.js";
import appSchema from "./app/schema.js";
import { resetScript, script } from "./app/script.js";

/**
 * A test app (`test/app`) with the component mounted: its credentials
 * handles are scripted in memory, and `inAction` runs code in its action.
 */

const appModules = import.meta.glob("./app/**/*.ts");

type QueryHandle = Extract<CredentialsHandle, { query: unknown }>["query"];
type ActionHandle = Extract<CredentialsHandle, { action: unknown }>["action"];

/** The test app's credentials handles, as an app passes them. */
export const credentialsQuery = makeFunctionReference<"query">(
  "credentials:query",
) as unknown as QueryHandle;
export const credentialsAction = makeFunctionReference<"action">(
  "credentials:action",
) as unknown as ActionHandle;

const actRun = makeFunctionReference<"action">("act:run");

export function testApp() {
  resetScript();
  const t = convexTest(appSchema, appModules);
  const component = register(t, "secrets");
  /** Runs `fn` inside an app action, with a real action ctx. */
  const inAction = async <T>(
    fn: (ctx: GenericActionCtx<never>) => Promise<T>,
  ): Promise<T> => {
    script.act = fn;
    return (await t.action(actRun, {})) as T;
  };
  const query = <T>(name: string, args: Record<string, unknown>) =>
    t.query(
      makeFunctionReference<"query">(name) as FunctionReference<"query">,
      args,
    ) as Promise<T>;
  return { t, component, inAction, query };
}
