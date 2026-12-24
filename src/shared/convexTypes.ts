import type { FunctionReference } from "convex/server";
import type { Credentials, CredentialsArgs, KeyringName } from "./types.js";

/**
 * The parts of the public contract that name Convex function references.
 * Kept apart from `types.ts` so the `./envelope` entry, which uses those
 * types, reaches no `convex` module.
 */

/**
 * The app's credentials callback. A function handle carries no kind at
 * runtime, so the app says which it gave: exactly one of `query` or `action`.
 */
export type CredentialsHandle =
  | {
      query: FunctionReference<
        "query",
        "internal",
        CredentialsArgs,
        Credentials | null
      >;
      action?: never;
    }
  | {
      action: FunctionReference<
        "action",
        "internal",
        CredentialsArgs,
        Credentials | null
      >;
      query?: never;
    };

/** One keyring as the app declares it. */
export type KeyringDecl =
  | { kek: "env"; releasable?: boolean }
  | {
      kek: "aws-kms";
      /**
       * A key ARN, `arn:aws:kms:<region>:<12 digits>:key/<id or mrk-id>`, in
       * the `aws` partition. Alias ARNs and bare ids are refused.
       */
      keyId: string;
      credentials: CredentialsHandle;
      /**
       * Fixed entries added to every encryption context. Keys are printable
       * ASCII not starting with `$`, `_` or `cs:` in any letter case (they are
       * stored as Convex field names, and `cs:` is the component's own), and no
       * two may differ only by case (IAM matches context key names
       * case-insensitively); at most 8 entries, each key and value at most 128
       * characters.
       */
      context?: Record<string, string>;
      releasable?: boolean;
    };

export type SecretsOptions = {
  keyrings: Record<KeyringName, KeyringDecl>;
  /** Per KMS keyring, a local endpoint to send KMS calls to instead of AWS (tests only). */
  testEndpoints?: Record<KeyringName, string>;
};
