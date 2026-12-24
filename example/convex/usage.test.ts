/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import {
  openSealed,
  type ReleasedKey,
  type SealedGroup,
} from "../../src/envelope.js";
import {
  createFakeKms,
  type FakeKms,
  fakeKmsProvider,
  register,
  registerProvider,
  resetProviders,
} from "../../src/test.js";
import { api, internal } from "./_generated/api";

const modules = import.meta.glob(["./**/*.*s", "!./**/*.test.ts"]);

const KEY_A =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const ALICE = { subject: "alice", issuer: "https://auth.example.com" };
const BOB = { subject: "bob", issuer: "https://auth.example.com" };
const WORKER_URL = "https://worker.example.com/jobs";

/** Random bytes as hex: throwaway credentials and values, made per test. */
const hex = (n: number) =>
  Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
/** A fresh 32-byte env KEK, standard base64. */
const kek = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
/** A value shaped like a provider API key, new for each test. */
const apiKey = () => `sk-live-${hex(20)}`;

type Sent = { url: string; headers: Headers; body: string };

/** Replaces `fetch` (the app's own outbound calls; KMS goes to the fake). */
function stubFetch(status = 200) {
  const sent: Sent[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      sent.push({
        url: String(input),
        headers: new Headers(init?.headers),
        body: typeof init?.body === "string" ? init.body : "",
      });
      return new Response(null, { status });
    }),
  );
  return sent;
}

let kms: FakeKms;
let workerToken: string;

beforeEach(() => {
  vi.stubEnv("SECRETS_KEKS", `app:1:${kek()}`);
  vi.stubEnv("EXAMPLE_KMS_KEY_ID", KEY_A);
  vi.stubEnv("EXAMPLE_KMS_ENDPOINT", undefined);
  vi.stubEnv("EXAMPLE_AWS_ACCESS_KEY_ID", `AKIA${hex(8).toUpperCase()}`);
  vi.stubEnv("EXAMPLE_AWS_SECRET_ACCESS_KEY", hex(20));
  vi.stubEnv("EXAMPLE_AWS_SESSION_TOKEN", undefined);
  workerToken = hex(16);
  vi.stubEnv("EXAMPLE_WORKER_URL", WORKER_URL);
  vi.stubEnv("EXAMPLE_WORKER_TOKEN", workerToken);
  kms = createFakeKms({ keys: [KEY_A] });
  registerProvider("aws-kms", fakeKmsProvider(kms));
});

afterEach(() => {
  resetProviders();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

/** The example deployed, with the component registered. */
function deploy() {
  const t = convexTest(undefined, modules);
  register(t);
  return t;
}

describe("a user's API keys", () => {
  test("a saved key is used server-side and never returned", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const key = apiKey();
    const sent = stubFetch();

    const saved = await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: key,
    });
    const used = await alice.action(api.usage.useApiKey, {
      service: "openai",
    });

    expect(saved).toBeNull();
    expect(used).toEqual({ ok: true });
    // The value reached the upstream call, and only there.
    expect(sent).toHaveLength(1);
    expect(sent[0].headers.get("authorization")).toBe(`Bearer ${key}`);
    expect(JSON.stringify([saved, used])).not.toContain(key);
  });

  test("an upstream refusal comes back as ok: false", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });
    stubFetch(401);

    expect(
      await alice.action(api.usage.useApiKey, { service: "openai" }),
    ).toEqual({ ok: false });
  });

  test("the list has names and hints, never values", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const openai = apiKey();
    const github = apiKey();
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: openai,
    });
    await alice.action(api.usage.saveApiKey, {
      service: "github",
      apiKey: github,
    });

    const listed = await alice.query(api.usage.listApiKeys, {});

    expect(listed.map((k) => k.service).sort()).toEqual(["github", "openai"]);
    for (const k of listed) {
      expect(Object.keys(k).sort()).toEqual(["hint", "service", "updatedAt"]);
    }
    const hints = Object.fromEntries(listed.map((k) => [k.service, k.hint]));
    expect(hints.openai?.endsWith(openai.slice(-4))).toBe(true);
    expect(hints.github?.endsWith(github.slice(-4))).toBe(true);
    const text = JSON.stringify(listed);
    expect(text).not.toContain(openai);
    expect(text).not.toContain(github);
  });

  test("each user sees and uses only their own keys", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const bob = t.withIdentity(BOB);
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });
    stubFetch();

    expect(await bob.query(api.usage.listApiKeys, {})).toEqual([]);
    await expect(
      bob.action(api.usage.useApiKey, { service: "openai" }),
    ).rejects.toThrow(/not found/);
    expect(
      await bob.mutation(api.usage.deleteApiKey, { service: "openai" }),
    ).toBe(false);
    expect(await alice.query(api.usage.listApiKeys, {})).toHaveLength(1);
  });

  test("delete removes the key", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });

    expect(
      await alice.mutation(api.usage.deleteApiKey, { service: "openai" }),
    ).toBe(true);
    expect(await alice.query(api.usage.listApiKeys, {})).toEqual([]);
    expect(
      await alice.mutation(api.usage.deleteApiKey, { service: "openai" }),
    ).toBe(false);
  });

  test("keys are kept under the KMS keyring's key", async () => {
    const t = deploy();
    await t.withIdentity(ALICE).action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });

    expect(kms.calls[0]).toMatchObject({
      op: "GenerateDataKey",
      keyId: KEY_A,
    });
  });

  test("a new key id applies from the next call; old groups keep theirs", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const bob = t.withIdentity(BOB);
    const aliceKey = apiKey();
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: aliceKey,
    });
    // `convex env set EXAMPLE_KMS_KEY_ID …`: no redeploy.
    const keyB = kms.createKey();
    vi.stubEnv("EXAMPLE_KMS_KEY_ID", keyB);
    kms.calls.length = 0;

    await bob.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });
    const sent = stubFetch();
    await alice.action(api.usage.useApiKey, { service: "openai" });

    expect(kms.calls.map((c) => [c.op, c.keyId])).toEqual([
      ["GenerateDataKey", keyB],
      ["Decrypt", KEY_A],
    ]);
    expect(sent[0].headers.get("authorization")).toBe(`Bearer ${aliceKey}`);
  });

  test("with no KMS key id set, the users keyring is not declared", async () => {
    vi.stubEnv("EXAMPLE_KMS_KEY_ID", undefined);
    const t = deploy();

    await expect(
      t.withIdentity(ALICE).action(api.usage.saveApiKey, {
        service: "openai",
        apiKey: apiKey(),
      }),
    ).rejects.toThrow(/keyring "users" is not declared/);
  });
});

describe("identity", () => {
  test("every public sample refuses a caller who isn't signed in", async () => {
    const t = deploy();
    const refused = /not signed in/;

    await expect(
      t.action(api.usage.saveApiKey, { service: "openai", apiKey: apiKey() }),
    ).rejects.toThrow(refused);
    await expect(t.query(api.usage.listApiKeys, {})).rejects.toThrow(refused);
    await expect(
      t.action(api.usage.useApiKey, { service: "openai" }),
    ).rejects.toThrow(refused);
    await expect(
      t.mutation(api.usage.deleteApiKey, { service: "openai" }),
    ).rejects.toThrow(refused);
    await expect(t.mutation(api.usage.startWorker, {})).rejects.toThrow(
      refused,
    );
    expect(kms.calls).toEqual([]);
  });
});

describe("releasing a user's key to a worker", () => {
  test("the worker gets the key and ciphertexts, and opens the values", async () => {
    vi.useFakeTimers();
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const openai = apiKey();
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: openai,
    });
    const sent = stubFetch();

    expect(await alice.mutation(api.usage.startWorker, {})).toBeNull();
    await t.finishAllScheduledFunctions(vi.runAllTimers);

    expect(sent).toHaveLength(1);
    expect(sent[0].url).toBe(WORKER_URL);
    expect(sent[0].headers.get("authorization")).toBe(`Bearer ${workerToken}`);
    // Ciphertexts and their key travel; no value does.
    expect(sent[0].body).not.toContain(openai);
    const { key, sealed } = JSON.parse(sent[0].body) as {
      key: ReleasedKey;
      sealed: SealedGroup;
    };
    expect(sealed.group).toBe("user:alice");
    expect(await openSealed(key, sealed)).toEqual({ openai });
  });

  test("the release is recorded with its purpose", async () => {
    const t = deploy();
    await t.withIdentity(ALICE).action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });
    stubFetch();

    await t.action(internal.usage.dispatchToWorker, { userId: "alice" });

    expect(kms.calls.map((c) => c.op)).toContain("Decrypt");
    const events = await t.query(internal.usage.recentEvents, {});
    expect(events[0]).toMatchObject({
      kind: "key_released",
      group: "user:alice",
      purpose: "worker",
    });
  });

  test("no worker configured is a clear error, before any release", async () => {
    vi.stubEnv("EXAMPLE_WORKER_URL", undefined);
    const t = deploy();
    await t.withIdentity(ALICE).action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: apiKey(),
    });
    kms.calls.length = 0;

    await expect(
      t.action(internal.usage.dispatchToWorker, { userId: "alice" }),
    ).rejects.toThrow(/EXAMPLE_WORKER_URL/);
    expect(kms.calls).toEqual([]);
  });
});

describe("operations", () => {
  test("check reports each declared keyring ready", async () => {
    const t = deploy();

    const report = await t.action(internal.usage.checkKeyrings, {});

    expect(report.map((r) => [r.keyring, r.kind, r.ok])).toEqual([
      ["app", "env", true],
      ["users", "aws-kms", true],
    ]);
  });
});
