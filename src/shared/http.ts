// `sized()` is ported from convex-fleet 0.6.0 (src/shared/http.ts), same
// author, Apache-2.0.

/**
 * How long one provider request may take, reply body included. A KMS call
 * answers in milliseconds; this only stops a hung connection from holding an
 * action for minutes. A request that runs out is a failure with no reply,
 * which the caller may retry.
 */
export const REQUEST_TIMEOUT_MS = 30_000;

/**
 * `req` as `fetch`'s init, its body read into memory, with the request's
 * timeout as its signal. Convex's runtime sends a `Request` object's body
 * chunked, with no `Content-Length`, and AWS read such a body as empty
 * (convex-fleet, EC2's Query API, found live); a buffered body goes out
 * sized.
 */
export async function sized(
  req: Request,
  timeoutMs: number = REQUEST_TIMEOUT_MS,
): Promise<RequestInit> {
  // `redirect` is never set: a self-hosted Convex runtime throws an
  // uncatchable error for it, and the default (`follow`) is what a Request
  // carries anyway.
  const init: RequestInit = {
    method: req.method,
    headers: req.headers,
    signal: AbortSignal.timeout(timeoutMs),
  };
  if (req.body !== null) init.body = await req.arrayBuffer();
  return init;
}
