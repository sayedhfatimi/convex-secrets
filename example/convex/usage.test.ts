/// <reference types="vite/client" />
import { AsyncLocalStorage } from "node:async_hooks";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { Secrets } from "../../src/client/index.js";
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
const OPENAI_URL = "https://api.openai.com/v1/models";
const GITHUB_URL = "https://api.github.com/user";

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
  vi.restoreAllMocks();
  vi.useRealTimers();
});

/**
 * Runs code outside the function convex-test is running: a call made from
 * inside one would be resolved in that function's component.
 */
const outside = AsyncLocalStorage.snapshot();

/**
 * Rotates alice's data key around the example's `releaseKey` calls (call 1
 * runs, then the rotation; before call 2, another), as another request
 * landing between the steps of a release would.
 */
function rotateDuringRelease(
  t: ReturnType<typeof deploy>,
  at: { afterFirst?: boolean; beforeSecond?: boolean },
) {
  const original = Secrets.prototype.releaseKey;
  const rotate = () =>
    outside(() => t.action(internal.usage.rotateUserKey, { userId: "alice" }));
  let calls = 0;
  vi.spyOn(Secrets.prototype, "releaseKey").mockImplementation(async function (
    this: Secrets,
    ...args
  ) {
    calls++;
    if (calls === 2 && at.beforeSecond) await rotate();
    const key = await original.apply(this, args);
    if (calls === 1 && at.afterFirst) await rotate();
    return key;
  });
}

/** HMAC-SHA256 of `body` under `secret`, as hex: what a webhook sender attaches. */
async function sign(secret: string, body: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(body));
  return Array.from(new Uint8Array(mac), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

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
    expect(sent[0].url).toBe(OPENAI_URL);
    expect(sent[0].headers.get("authorization")).toBe(`Bearer ${key}`);
    expect(JSON.stringify([saved, used])).not.toContain(key);
  });

  test("each service's key goes only to that service's upstream", async () => {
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
    const sent = stubFetch();

    await alice.action(api.usage.useApiKey, { service: "github" });
    await alice.action(api.usage.useApiKey, { service: "openai" });

    expect(sent.map((s) => [s.url, s.headers.get("authorization")])).toEqual([
      [GITHUB_URL, `Bearer ${github}`],
      [OPENAI_URL, `Bearer ${openai}`],
    ]);
  });

  test("a service the app doesn't know is refused", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const unknown = { service: "evil" } as unknown as { service: "openai" };

    await expect(
      alice.action(api.usage.saveApiKey, { ...unknown, apiKey: apiKey() }),
    ).rejects.toThrow(/evil/);
    await expect(alice.action(api.usage.useApiKey, unknown)).rejects.toThrow(
      /evil/,
    );
    expect(kms.calls).toEqual([]);
  });

  test("a key is trimmed, and one that isn't printable ASCII is refused", async () => {
    const t = deploy();
    const alice = t.withIdentity(ALICE);
    const key = apiKey();
    await alice.action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: `  ${key}\n`,
    });
    const sent = stubFetch();
    await alice.action(api.usage.useApiKey, { service: "openai" });
    expect(sent[0].headers.get("authorization")).toBe(`Bearer ${key}`);

    for (const bad of ["", "   ", `${key}\r\nx-injected: 1`, `${key}é`]) {
      const refused = alice.action(api.usage.saveApiKey, {
        service: "github",
        apiKey: bad,
      });
      await expect(refused).rejects.toThrow(/printable ASCII/);
      // The refusal never echoes the value.
      await refused.catch((e: Error) => {
        if (bad.trim() !== "") expect(e.message).not.toContain(key);
      });
    }
    expect(await alice.query(api.usage.listApiKeys, {})).toHaveLength(1);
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
    expect(kms.calls).toEqual([]);
  });
});

describe("releasing a user's key to a worker", () => {
  /** Alice with one saved key; returns its value. */
  async function aliceWithKey(t: ReturnType<typeof deploy>) {
    const openai = apiKey();
    await t.withIdentity(ALICE).action(api.usage.saveApiKey, {
      service: "openai",
      apiKey: openai,
    });
    return openai;
  }

  test("the worker gets the key and ciphertexts, and opens the values", async () => {
    vi.useFakeTimers();
    const t = deploy();
    const openai = await aliceWithKey(t);
    const sent = stubFetch();

    // The app's own authorised code starts it, for a user it vouches for.
    expect(
      await t.mutation(internal.usage.startWorker, { userId: "alice" }),
    ).toBeNull();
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
    await aliceWithKey(t);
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

  test("a rotation between the release and the read is released again", async () => {
    const t = deploy();
    const openai = await aliceWithKey(t);
    const sent = stubFetch();
    rotateDuringRelease(t, { afterFirst: true });

    await t.action(internal.usage.dispatchToWorker, { userId: "alice" });

    expect(sent).toHaveLength(1);
    const { key, sealed } = JSON.parse(sent[0].body) as {
      key: ReleasedKey;
      sealed: SealedGroup;
    };
    expect([key.dekVersion, sealed.dekVersion]).toEqual([2, 2]);
    expect(await openSealed(key, sealed)).toEqual({ openai });
  });

  test("a group still rotating after a second release is not sent", async () => {
    const t = deploy();
    await aliceWithKey(t);
    const sent = stubFetch();
    rotateDuringRelease(t, { afterFirst: true, beforeSecond: true });

    await expect(
      t.action(internal.usage.dispatchToWorker, { userId: "alice" }),
    ).rejects.toThrow(/rotated/);
    expect(sent).toEqual([]);
  });

  test("a user with no keys releases nothing", async () => {
    const t = deploy();
    await aliceWithKey(t);
    await t
      .withIdentity(ALICE)
      .mutation(api.usage.deleteApiKey, { service: "openai" });
    const sent = stubFetch();
    kms.calls.length = 0;

    // Alice's group is there but empty; Bob has none.
    await t.action(internal.usage.dispatchToWorker, { userId: "alice" });
    await t.action(internal.usage.dispatchToWorker, { userId: "bob" });

    expect(kms.calls).toEqual([]);
    expect(sent).toEqual([]);
    const events = await t.query(internal.usage.recentEvents, {});
    expect(events.map((e) => e.kind)).not.toContain("key_released");
  });

  test("no worker configured is a clear error, before any release", async () => {
    vi.stubEnv("EXAMPLE_WORKER_URL", undefined);
    const t = deploy();
    await aliceWithKey(t);
    kms.calls.length = 0;

    await expect(
      t.action(internal.usage.dispatchToWorker, { userId: "alice" }),
    ).rejects.toThrow(/EXAMPLE_WORKER_URL/);
    expect(kms.calls).toEqual([]);
  });

  test("a worker URL that isn't https is refused before any release", async () => {
    vi.stubEnv("EXAMPLE_WORKER_URL", "http://worker.example.com/jobs");
    const t = deploy();
    await aliceWithKey(t);
    const sent = stubFetch();
    kms.calls.length = 0;

    await expect(
      t.action(internal.usage.dispatchToWorker, { userId: "alice" }),
    ).rejects.toThrow(/https/);
    expect(kms.calls).toEqual([]);
    expect(sent).toEqual([]);
  });
});

describe("the app's webhook signing secret (env keyring)", () => {
  test("set by an admin action, read by a query to verify a delivery", async () => {
    const t = deploy();
    const secret = `whsec_${hex(24)}`;
    const body = JSON.stringify({ event: "invoice.paid", id: hex(4) });

    expect(
      await t.action(internal.usage.setWebhookSecret, { secret }),
    ).toBeNull();
    const ok = await t.query(internal.usage.verifyWebhook, {
      body,
      signature: await sign(secret, body),
    });
    const tampered = await t.query(internal.usage.verifyWebhook, {
      body: `${body} `,
      signature: await sign(secret, body),
    });
    const garbage = await t.query(internal.usage.verifyWebhook, {
      body,
      signature: "not hex",
    });

    expect([ok, tampered, garbage]).toEqual([true, false, false]);
    // An env keyring: no KMS call, and the read ran in a query.
    expect(kms.calls).toEqual([]);
  });

  test("verifying before the secret is set is a clear error", async () => {
    const t = deploy();

    await expect(
      t.query(internal.usage.verifyWebhook, { body: "{}", signature: "00" }),
    ).rejects.toThrow(/webhook signing secret is not set/);
  });

  test("a secret that isn't printable ASCII is refused", async () => {
    const t = deploy();

    await expect(
      t.action(internal.usage.setWebhookSecret, { secret: " \n" }),
    ).rejects.toThrow(/printable ASCII/);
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
