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
 * Either key variable (`accessKeyId` or `secretAccessKey`) unset (missing
 * or empty) answers `null`: this deployment has no AWS key, and the
 * component refuses the call with `credentials_failed`. A named
 * `sessionToken` variable that is unset is left out, as the token is
 * optional. It returns no `keyArn`: one key serves every tenant.
 */
export function awsEnvCredentials(names: AwsEnvCredentialNames) {
  return internalQueryGeneric({
    args: credentialsArgs,
    returns: vCredentials,
    handler: async (): Promise<Credentials | null> => {
      const read = (name: string | undefined) =>
        name === undefined ? undefined : process.env[name] || undefined;
      const accessKeyId = read(names.accessKeyId);
      const secretAccessKey = read(names.secretAccessKey);
      if (accessKeyId === undefined || secretAccessKey === undefined) {
        return null;
      }
      const sessionToken = read(names.sessionToken);
      return {
        accessKeyId,
        secretAccessKey,
        ...(sessionToken === undefined ? {} : { sessionToken }),
      };
    },
  });
}
