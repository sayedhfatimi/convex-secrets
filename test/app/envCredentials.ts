import { awsEnvCredentials } from "../../src/client/credentials.js";

/** The helper as an app exports it. */
export const withSession = awsEnvCredentials({
  accessKeyId: "TEST_AWS_KEY_ID",
  secretAccessKey: "TEST_AWS_SECRET",
  sessionToken: "TEST_AWS_SESSION",
});

export const withoutSession = awsEnvCredentials({
  accessKeyId: "TEST_AWS_KEY_ID",
  secretAccessKey: "TEST_AWS_SECRET",
});
