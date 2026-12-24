import { createFakeKms, type FakeKmsCall } from "../src/providers/fake-kms.js";

/**
 * A fake AWS KMS over HTTP for the backend probes
 * (`example/scripts/backend-probes.ts`): KMS's JSON API answered by
 * `createFakeKms` (the in-memory KMS the unit tests use), so the deployed
 * example's real KMS provider (signing, error classification, retries) runs
 * against it through `testEndpoints`. `scripts/fake-kms-up.sh` runs this file
 * in a bun container on the backend's docker network, with the repo mounted
 * read-only, where the example reaches it as `http://cs-fake-kms:4010`.
 *
 * The API is `POST /` with `X-Amz-Target: TrentService.<op>`, as KMS takes
 * it. Its keys are the fixed `FAKE_KMS_KEYS` (made per process: a restart
 * forgets every key and so every blob). Beside it, fake-only routes for the
 * probes (`/_fake/...`, no signature: the fake holds nothing real):
 *
 * - `GET /_fake/keys`: `{ keys: [{ arn, state }] }`.
 * - `POST /_fake/keys/disable` and `/_fake/keys/enable` `{ arn }`: a key's
 *   state, as `DisableKey`/`EnableKey` would set it.
 * - `GET /_fake/calls`: `{ calls }`, every API request's operation, key id
 *   and encryption context, in order (names only: never a blob, a data key
 *   or a credential).
 */

const ACCOUNT = "111122223333";

/** The fake's keys: two in `us-east-1`, one in `eu-west-2`. */
export const FAKE_KMS_KEYS = [
  `arn:aws:kms:us-east-1:${ACCOUNT}:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f1`,
  `arn:aws:kms:us-east-1:${ACCOUNT}:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f2`,
  `arn:aws:kms:eu-west-2:${ACCOUNT}:key/5e3c0a4f-1b2d-4c6e-8f90-a1b2c3d4e5f3`,
] as const;

export type FakeKeyState = "Enabled" | "Disabled";

export type FakeKmsServer = {
  handle(req: Request): Promise<Response>;
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

export function fakeKmsServer(
  keys: readonly string[] = FAKE_KMS_KEYS,
): FakeKmsServer {
  const kms = createFakeKms({ keys: [...keys] });
  const states = new Map<string, FakeKeyState>(keys.map((k) => [k, "Enabled"]));

  async function arnOf(req: Request): Promise<string | Response> {
    const body = (await req.json().catch(() => null)) as {
      arn?: unknown;
    } | null;
    const arn = body?.arn;
    if (typeof arn !== "string" || !states.has(arn)) {
      return json({ error: "no such fake key" }, 404);
    }
    return arn;
  }

  async function control(req: Request, path: string): Promise<Response> {
    if (req.method === "GET" && path === "/_fake/keys") {
      return json({
        keys: [...states].map(([arn, state]) => ({ arn, state })),
      });
    }
    if (req.method === "GET" && path === "/_fake/calls") {
      const calls: FakeKmsCall[] = kms.calls.map((c) => ({ ...c }));
      return json({ calls });
    }
    if (
      req.method === "POST" &&
      (path === "/_fake/keys/disable" || path === "/_fake/keys/enable")
    ) {
      const arn = await arnOf(req);
      if (arn instanceof Response) return arn;
      if (path.endsWith("/disable")) {
        kms.disableKey(arn);
        states.set(arn, "Disabled");
      } else {
        kms.enableKey(arn);
        states.set(arn, "Enabled");
      }
      return json({ arn, state: states.get(arn) });
    }
    return json({ error: `no route ${req.method} ${path}` }, 404);
  }

  return {
    async handle(req: Request): Promise<Response> {
      const { pathname } = new URL(req.url);
      if (pathname.startsWith("/_fake/")) return control(req, pathname);
      if (pathname === "/" && req.method === "POST") return kms.fetch(req);
      return json({ error: `no route ${req.method} ${pathname}` }, 404);
    },
  };
}

type BunServe = {
  serve(options: {
    hostname: string;
    port: number;
    fetch(req: Request): Promise<Response>;
  }): unknown;
};

// Run as a script (`bun test/fake-kms-server.ts`): serve on PORT (default
// 4010).
const bun = (globalThis as { Bun?: BunServe }).Bun;
if (bun !== undefined && (import.meta as { main?: boolean }).main) {
  const port = Number(process.env.PORT ?? "4010");
  const fake = fakeKmsServer();
  bun.serve({ hostname: "0.0.0.0", port, fetch: (req) => fake.handle(req) });
  console.log(`fake KMS on :${port}`);
}
