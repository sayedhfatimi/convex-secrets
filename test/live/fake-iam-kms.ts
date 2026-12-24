import { fakeKmsServer } from "../fake-kms-server.js";

/**
 * LOCAL REHEARSALS ONLY: the fake KMS (`test/fake-kms-server.ts`) behind a
 * stand-in for the live IAM policy, so steps 2 and 3 can be rehearsed
 * without AWS. Every operation but `DescribeKey` is refused, with KMS's
 * `AccessDeniedException` (as recorded live), unless each encryption context
 * it carries (`EncryptionContext`, `SourceEncryptionContext`,
 * `DestinationEncryptionContext`) has `instance` = `lt-1`, `cs:keyring`
 * starting `lt-`, and no keys beyond `cs:keyring`, `cs:group`, `cs:tenant`
 * and `instance`. `POST /_iam/alias {"on":true}` stands in for the inline
 * policy swapped to name the alias ARN: every operation but `DescribeKey` refused.
 * Real IAM is what the live run proves; this proves only that the harness
 * reports such refusals.
 *
 * Run like `scripts/fake-kms-up.sh` does, in the pinned bun image with the
 * repo mounted read-only: `bun test/live/fake-iam-kms.ts` (PORT, default 4010).
 */

const ALLOWED = new Set(["cs:keyring", "cs:group", "cs:tenant", "instance"]);
const ACCOUNT = "111122223333";

const fake = fakeKmsServer();
let aliasPolicy = false;

function allowed(ctx: unknown): boolean {
  if (typeof ctx !== "object" || ctx === null) return true;
  const c = ctx as Record<string, unknown>;
  return (
    Object.keys(c).every((k) => ALLOWED.has(k)) &&
    c.instance === "lt-1" &&
    typeof c["cs:keyring"] === "string" &&
    c["cs:keyring"].startsWith("lt-")
  );
}

function denied(op: string, keyId: string): Response {
  const action = op === "ReEncrypt" ? "ReEncryptFrom" : op;
  const id = `fakeiam${Date.now()}`;
  return new Response(
    JSON.stringify({
      __type: "AccessDeniedException",
      Message: `User: arn:aws:iam::${ACCOUNT}:user/fake-iam is not authorized to perform: kms:${action} on resource: ${keyId} because no identity-based policy allows the kms:${action} action. Go to https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1#/authorization-details/${id} for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: ${id}`,
    }),
    {
      status: 400,
      headers: { "content-type": "application/x-amz-json-1.1" },
    },
  );
}

async function handle(req: Request): Promise<Response> {
  const { pathname } = new URL(req.url);
  if (req.method === "POST" && pathname === "/_iam/alias") {
    const body = (await req.json().catch(() => ({}))) as { on?: unknown };
    aliasPolicy = body.on === true;
    return Response.json({ aliasPolicy });
  }
  if (req.method === "POST" && pathname === "/") {
    const op = (req.headers.get("x-amz-target") ?? "").replace(
      /^TrentService\./,
      "",
    );
    const body = (await req
      .clone()
      .json()
      .catch(() => ({}))) as Record<string, unknown>;
    const keyId = String(body.KeyId ?? body.DestinationKeyId ?? "");
    if (op !== "DescribeKey") {
      const contexts = [
        body.EncryptionContext,
        body.SourceEncryptionContext,
        body.DestinationEncryptionContext,
      ];
      if (aliasPolicy || !contexts.every(allowed)) return denied(op, keyId);
    }
  }
  return fake.handle(req);
}

type BunServe = {
  serve(options: {
    hostname: string;
    port: number;
    fetch(req: Request): Promise<Response>;
  }): unknown;
};

const bun = (globalThis as { Bun?: BunServe }).Bun;
if (bun !== undefined) {
  const port = Number(process.env.PORT ?? "4010");
  bun.serve({ hostname: "0.0.0.0", port, fetch: handle });
  console.log(`fake KMS behind a fake IAM policy on :${port}`);
}
