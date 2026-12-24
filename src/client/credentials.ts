// Follows convex-fleet 0.6.0 (src/client/index.ts, `envCredentials`), same
// author, Apache-2.0.
import { internalQueryGeneric } from "convex/server";
import type { Credentials } from "../shared/types.js";
import { credentialsArgs, vCredentials } from "../shared/validators.js";

/** The names of the environment variables holding one AWS access key. */
export type AwsEnvCredentialNames = {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
};

/**
 * A credentials callback for a KMS keyring that reads an AWS access key
 * from the app's environment variables, by name. The app exports it and
 * passes it as the keyring's `credentials`:
 *
 * ```ts
 * // convex/secrets.ts
 * export const awsCredentials = awsEnvCredentials({
 *   accessKeyId: "SECRETS_AWS_ACCESS_KEY_ID",
 *   secretAccessKey: "SECRETS_AWS_SECRET_ACCESS_KEY",
 * });
 * // credentials: { query: internal.secrets.awsCredentials }
 * ```
 *
 * Every named variable unset (missing or empty) answers `null`: this
 * deployment has no AWS key, and the component refuses the call with
 * `credentials_failed`. Only some of them set (an optional `sessionToken`
 * included) throws naming the unset ones, never a value; the component
 * passes on only `credentials_failed`. It returns no `keyArn`: one key
 * serves every tenant.
 */
export function awsEnvCredentials(names: AwsEnvCredentialNames) {
  return internalQueryGeneric({
    args: credentialsArgs,
    returns: vCredentials,
    handler: async (): Promise<Credentials | null> => {
      // An optional name given as `undefined` names no variable.
      const mapped = Object.values(names).filter(
        (name): name is string => typeof name === "string",
      );
      const unset = mapped.filter((name) => !process.env[name]);
      if (unset.length === mapped.length) return null;
      if (unset.length > 0) {
        throw new Error(
          `environment variable${unset.length === 1 ? "" : "s"} ${unset.join(", ")} ${unset.length === 1 ? "is" : "are"} not set`,
        );
      }
      const read = (name: string): string => process.env[name] as string;
      return {
        accessKeyId: read(names.accessKeyId),
        secretAccessKey: read(names.secretAccessKey),
        ...(names.sessionToken === undefined
          ? {}
          : { sessionToken: read(names.sessionToken) }),
      };
    },
  });
}
