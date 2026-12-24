import { describe, expect, test } from "vitest";
import { jobSummary } from "./convex/harness.js";

describe("jobSummary", () => {
  test("masks AWS account ids in the job's error and unavailable reasons", () => {
    const arn = "arn:aws:kms:us-east-1:123456789012:key/abcd-1234";
    const summary = jobSummary({
      finished: true,
      done: 0,
      unavailableCount: 1,
      unavailable: [{ group: "g", reason: `key_unavailable: ${arn}` }],
      error: `stopped at ${arn}`,
      startedAt: 1,
      finishedAt: 2,
    } as unknown as Parameters<typeof jobSummary>[0]);

    const shown = JSON.stringify(summary);
    expect(shown).not.toContain("123456789012");
    expect(shown).toContain("key_unavailable: arn:aws:kms:us-east-1:<account>");
    expect(shown).toContain("stopped at arn:aws:kms:us-east-1:<account>");
  });
});
