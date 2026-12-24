/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import {
  createFakeKms,
  type FakeKms,
  fakeKmsProvider,
  register,
  registerProvider,
  resetProviders,
} from "../../src/test.js";
import { api, internal } from "./_generated/api";
import { bucketSecretKey, openJob, TEAM_KEYS } from "./readmeExamples";
import { secretsFor } from "./secrets";

const modules = import.meta.glob(["./**/*.*s", "!./**/*.test.ts"]);

const KEY_A =
  "arn:aws:kms:us-east-1:111122223333:key/0000aaaa-12ab-34cd-56ef-1234567890ab";
const ACME_KEY = TEAM_KEYS.acme as string;
const ACME = {
  subject: "alice",
  issuer: "https://auth.example.com",
  team_id: "acme",
};
const GLOBEX = {
  subject: "bob",
  issuer: "https://auth.example.com",
  team_id: "globex",
};

const hex = (n: number) =>
  Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
const kek = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));

let kms: FakeKms;

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", `app:1:${kek()}`);
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", KEY_A);
  vi.stubEnv("EXAMPLE_KMS_ENDPOINT", undefined);
  vi.stubEnv("EXAMPLE_AWS_ACCESS_KEY_ID", `AKIA${hex(8).toUpperCase()}`);
  vi.stubEnv("EXAMPLE_AWS_SECRET_ACCESS_KEY", hex(20));
  vi.stubEnv("EXAMPLE_AWS_SESSION_TOKEN", undefined);
  kms = createFakeKms({ keys: [KEY_A, ACME_KEY] });
  registerProvider("aws-kms", fakeKmsProvider(kms));
});

afterEach(() => {
  resetProviders();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

function deploy() {
  const t = convexTest(undefined, modules);
  register(t);
  return t;
}

describe("the docs' samples against the fake KMS", () => {
  test("a group made in an action takes puts from a mutation", async () => {
    const t = deploy();
    expect(await t.action(internal.readmeExamples.createSettings, {})).toEqual({
      created: true,
      dekVersion: 1,
    });
    expect(await t.action(internal.readmeExamples.createSettings, {})).toEqual({
      created: false,
      dekVersion: 1,
    });
    const value = hex(16);
    await t.mutation(internal.readmeExamples.setSetting, {
      name: "smtp-password",
      value,
    });
    const got = await t.run((ctx) =>
      secretsFor().get(ctx, { group: "app:settings", name: "smtp-password" }),
    );
    expect(got).toMatchObject({ ok: true, value });
  });

  test("a team's key goes under the team's own KMS key, with the fixed context", async () => {
    const t = deploy();
    const value = `crm-${hex(12)}`;
    await t
      .withIdentity(ACME)
      .action(api.readmeExamples.saveTeamCrmKey, { apiKey: value });
    const generate = kms.calls.find((c) => c.op === "GenerateDataKey");
    expect(generate?.keyId).toBe(ACME_KEY);
    expect(generate?.context).toEqual({
      "cs:keyring": "teams",
      "cs:group": "integrations",
      "cs:tenant": "acme",
      app: "example",
    });
    const listed = await t
      .withIdentity(ACME)
      .query(api.readmeExamples.teamIntegrations, {});
    expect(listed).toEqual([{ name: "crm", hint: `••••${value.slice(-4)}` }]);
    expect(JSON.stringify(listed)).not.toContain(value);
    // Another team sees nothing of it.
    expect(
      await t
        .withIdentity(GLOBEX)
        .query(api.readmeExamples.teamIntegrations, {}),
    ).toEqual([]);
    // A team with no key of its own uses the keyring's.
    await t
      .withIdentity(GLOBEX)
      .action(api.readmeExamples.saveTeamCrmKey, { apiKey: hex(12) });
    const last = kms.calls.filter((c) => c.op === "GenerateDataKey").at(-1);
    expect(last?.keyId).toBe(KEY_A);
    await expect(
      t.query(api.readmeExamples.teamIntegrations, {}),
    ).rejects.toThrow(/not signed in/);
  });

  test("a client sees a SecretsError as its code only", async () => {
    const t = deploy();
    const alice = t.withIdentity({ subject: "alice" });
    const error = await alice
      .action(api.readmeExamples.canReadMyKey, { service: "openai" })
      .catch((e: unknown) => e);
    expect((error as { data?: unknown }).data).toEqual({ code: "not_found" });
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: `sk-${hex(16)}`,
    });
    expect(
      await alice.action(api.readmeExamples.canReadMyKey, {
        service: "openai",
      }),
    ).toBe(true);
  });

  test("rotateAppKek runs a job to the end, and moveToKms moves a group", async () => {
    vi.useFakeTimers();
    const t = deploy();
    await t.action(internal.readmeExamples.createSettings, {});
    const value = hex(16);
    await t.mutation(internal.readmeExamples.setSetting, { name: "a", value });
    vi.stubEnv("SECRETS_KEKS", `${process.env.SECRETS_KEKS},app:2:${kek()}`);
    const { jobId } = await t.mutation(
      internal.readmeExamples.rotateAppKek,
      {},
    );
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(
      await t.query(internal.readmeExamples.rotation, { jobId }),
    ).toMatchObject({ done: 1, unavailableCount: 0, finished: true });

    await t.action(internal.readmeExamples.moveToKms, {
      group: "app:settings",
    });
    expect(kms.calls.map((c) => c.op)).toContain("Encrypt");
    // Now a KMS keyring's group: read from an action only.
    await expect(
      t.run((ctx) =>
        secretsFor().get(ctx, { group: "app:settings", name: "a" }),
      ),
    ).rejects.toMatchObject({ code: "wrong_context" });
    expect(
      await t.action(internal.docsTesting.readSettingInAction, {
        name: "a",
      }),
    ).toBe(value);
  });

  test("pruneEvents deletes old events and reschedules while more remain", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(Date.UTC(2026, 0, 1));
    const t = deploy();
    await t.action(internal.readmeExamples.createSettings, {});
    await t.mutation(internal.readmeExamples.setSetting, {
      name: "a",
      value: hex(8),
    });
    const before = await t.query(internal.docsTesting.recentHistory, {});
    expect(before.page.length).toBe(2);
    vi.setSystemTime(Date.UTC(2026, 5, 1));
    await t.mutation(internal.readmeExamples.pruneEvents, {});
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    const after = await t.query(internal.docsTesting.recentHistory, {});
    expect(after.page).toEqual([]);
  });

  test("userHistory pages one user's events, newest first", async () => {
    const t = deploy();
    const alice = t.withIdentity({ subject: "alice" });
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: `sk-${hex(16)}`,
    });
    const page = await t.query(internal.readmeExamples.userHistory, {
      userId: "alice",
    });
    expect(page.page.map((e) => e.kind)).toEqual(["put", "group_created"]);
    expect(
      (
        await t.query(internal.readmeExamples.userHistory, {
          userId: "bob",
        })
      ).page,
    ).toEqual([]);
  });

  test("the sibling helpers read provider keys; the query one needs an env keyring", async () => {
    const t = deploy();
    const resend = `re_${hex(12)}`;
    const r2 = hex(20);
    await t.action(internal.readmeExamples.setProviderKey, {
      name: "resend-api-key",
      value: resend,
    });
    await t.action(internal.readmeExamples.setProviderKey, {
      name: "r2-secret-access-key",
      value: r2,
    });
    expect(await t.run((ctx) => bucketSecretKey(ctx))).toBe(r2);
    expect(await t.action(internal.docsTesting.readResendKey, {})).toBe(resend);
    expect(
      await t.action(internal.docsTesting.readHetznerToken, {
        tenant: "acme",
      }),
    ).toBeNull();
  });

  test("openJob opens a released group with the worker's token, and nothing without it", async () => {
    const t = deploy();
    const alice = t.withIdentity({ subject: "alice" });
    const value = `sk-${hex(16)}`;
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: value,
    });
    const { key, sealed } = await t.action(
      internal.docsTesting.releaseForTest,
      { group: "user:alice" },
    );
    const token = hex(16);
    const request = (auth: string) =>
      new Request("https://worker.example.com/jobs", {
        method: "POST",
        headers: { authorization: auth, "content-type": "application/json" },
        body: JSON.stringify({ key, sealed }),
      });
    expect(await openJob(request(`Bearer ${token}`), token)).toEqual({
      openai: value,
    });
    expect(await openJob(request("Bearer wrong"), token)).toBeNull();
    expect(await openJob(request(""), token)).toBeNull();
  });

  test("startMyJob schedules the worker job for the signed-in user only", async () => {
    vi.useFakeTimers();
    const t = deploy();
    await expect(t.mutation(api.readmeExamples.startMyJob, {})).rejects.toThrow(
      /not signed in/,
    );
    // No keys saved: the job releases nothing.
    await t
      .withIdentity({ subject: "alice" })
      .mutation(api.readmeExamples.startMyJob, {});
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(kms.calls).toEqual([]);
  });
});
