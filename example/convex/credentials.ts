import { awsEnvCredentials } from "../../src/client/index.js";

/**
 * The only place an AWS key is read. The component calls it for each KMS
 * call (with the keyring, the tenant, the purpose and the key ARN), uses the
 * answer in memory and keeps nothing. It reads the variables by name, so the
 * key lives in the deployment's environment, never in code; with either one
 * unset it answers `null` and the component refuses the call with
 * `credentials_failed`.
 */
export const aws = awsEnvCredentials({
  accessKeyId: "EXAMPLE_AWS_ACCESS_KEY_ID",
  secretAccessKey: "EXAMPLE_AWS_SECRET_ACCESS_KEY",
  sessionToken: "EXAMPLE_AWS_SESSION_TOKEN",
});
