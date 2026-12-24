/// <reference types="vite/client" />
// Test helpers for the KMS provider: recorded replies (`test/fixtures/kms`,
// live captures where KMS was provoked, assumed shapes elsewhere: see
// `test/fixtures/README.md`) and a `fetch` that records what it was sent.

/**
 * A recorded KMS reply: the HTTP status and the JSON body (or raw text), and
 * in a fixture file where it came from (`_source`, never sent).
 */
export type Fixture = { status: number; body: unknown; _source?: string };

const fixtures = import.meta.glob<Fixture>("./fixtures/kms/*.json", {
  eager: true,
  import: "default",
});

/** `test/fixtures/kms/<name>.json`. */
export function fixture(name: string): Fixture {
  const f = fixtures[`./fixtures/kms/${name}.json`];
  if (!f) throw new Error(`no KMS fixture ${name}`);
  return structuredClone(f);
}

/** A fixture as a `Response`. */
export function reply(f: Fixture | string): Response {
  const { status, body } = typeof f === "string" ? fixture(f) : f;
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return new Response(text === "" ? null : text, {
    status,
    headers: { "content-type": "application/x-amz-json-1.1" },
  });
}

export const KEY =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
export const KEY2 =
  "arn:aws:kms:us-east-1:111122223333:key/0987dcba-09fe-87dc-65ba-ab0987654321";
export const EU_KEY =
  "arn:aws:kms:eu-west-2:111122223333:key/11112222-3333-4444-5555-666677778888";

/** Throwaway-shaped credentials (AWS's documented examples). */
export const CREDS = {
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  sessionToken: "IQoJb3JpZ2luX2VjEXAMPLESESSIONTOKENxyz0123456789",
};

/** 2026-12-23T12:00:00Z. */
export const NOW = Date.UTC(2026, 11, 23, 12, 0, 0);

export type Sent = { url: string; init: RequestInit; headers: Headers };

/**
 * A `fetch` answering from `replies` in order (an `Error` is thrown as a
 * network failure), recording each request.
 */
export function recorder(replies: (Fixture | string | Error)[]) {
  const sent: Sent[] = [];
  const queue = [...replies];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const i = init ?? {};
    sent.push({ url: String(input), init: i, headers: new Headers(i.headers) });
    const next = queue.shift();
    if (next === undefined) throw new Error("no reply left");
    if (next instanceof Error) throw next;
    return reply(next);
  }) as typeof globalThis.fetch;
  return { fetch, sent };
}

/** The UTF-8 text of a sent body. */
export function bodyText(init: RequestInit): string {
  const b = init.body;
  if (typeof b === "string") return b;
  if (b instanceof ArrayBuffer) return new TextDecoder().decode(b);
  if (b instanceof Uint8Array) return new TextDecoder().decode(b);
  throw new Error("unexpected body type");
}

/** The parsed JSON of a sent body. */
export function bodyJson(init: RequestInit): Record<string, unknown> {
  return JSON.parse(bodyText(init)) as Record<string, unknown>;
}
