import type {
  GenericActionCtx,
  GenericMutationCtx,
  GenericQueryCtx,
} from "convex/server";
import type { CredentialsArgs } from "../../src/shared/types.js";

/**
 * What the test app's handles do and saw. Module state, set by a test; the
 * handles and the test share one module instance.
 */

/** The secret the credentials handle returns: no error may hold it. */
export const TEST_SECRET = "sk-test-secret-do-not-leak-4b1e8d";
export const TEST_KEY_ID = "AKIATESTKEYID0000001";

export type CredentialsCall = CredentialsArgs & { via: "query" | "action" };

const defaultRespond = (): unknown => ({
  accessKeyId: TEST_KEY_ID,
  secretAccessKey: TEST_SECRET,
});

export const script: {
  calls: CredentialsCall[];
  respond: (call: CredentialsCall) => unknown;
  /** What `act:run` does with its action ctx. */
  act: (ctx: GenericActionCtx<never>) => Promise<unknown>;
  /** What `act:mutate` does with its mutation ctx. */
  mutate: (ctx: GenericMutationCtx<never>) => Promise<unknown>;
  /** What `act:read` does with its query ctx. */
  read: (ctx: GenericQueryCtx<never>) => Promise<unknown>;
} = {
  calls: [],
  respond: defaultRespond,
  act: async () => null,
  mutate: async () => null,
  read: async () => null,
};

export function resetScript(): void {
  script.calls = [];
  script.respond = defaultRespond;
  script.act = async () => null;
  script.mutate = async () => null;
  script.read = async () => null;
}
