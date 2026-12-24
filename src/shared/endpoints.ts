// Ported from convex-fleet 0.6.0 (src/shared/endpoints.ts, and
// `endpointSecrets` from src/shared/http.ts), same author, Apache-2.0:
// only the `testEndpoints` rule, since nothing here is simulated.

/**
 * A keyring's `testEndpoints` entry, checked in one place by the client (at
 * construction) and by the component (before the credentials handle is
 * asked). The app's real credentials go with each call, so only `http://` to
 * a private IP literal or to a single-label host name (a docker
 * container's, say) is accepted. The runtime has no DNS lookup, so a name
 * with a dot could lead anywhere.
 *
 * The host is read from the parsed URL, as `fetch` will read it: userinfo
 * (`10.0.0.1@evil.test`) and numeric forms (`http://134744072`, which is
 * 8.8.8.8) can't pass for a private address.
 */

/** A base URL a provider appends its paths to: parsed, with no userinfo, query or hash. */
function baseUrl(url: unknown): URL | string {
  if (typeof url !== "string") return "must be a string";
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "is not a URL";
  }
  if (u.username !== "" || u.password !== "") {
    return "must carry no user or password";
  }
  if (u.search !== "" || u.hash !== "") {
    return "must have no query or fragment";
  }
  return u;
}

/**
 * A checked endpoint as providers get it: the URL as parsed (lowercase
 * scheme and host, numeric hosts as addresses, default port dropped), its
 * origin and path without a trailing `/`, since providers append paths that
 * start with one. Call it only on a URL `testEndpointProblem` accepted.
 */
export function normalEndpoint(url: string): string {
  const u = new URL(url);
  return `${u.origin}${u.pathname}`.replace(/\/+$/, "");
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
/** One DNS label: letters, digits and inner hyphens (the URL parser lowercases it). */
const SINGLE_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** 10/8, 172.16/12, 192.168/16 and loopback 127/8; the parser's canonical dotted form only. */
function privateIpv4(host: string): boolean {
  const m = IPV4.exec(host);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

/**
 * Loopback `::1` and unique-local `fc00::/7` (RFC 4193: a first group from
 * `fc00` to `fdff`), as the parser writes them (`[...]`, lowercase,
 * compressed, leading zeros dropped). `fc::1` is `00fc::1`: not in it.
 */
function privateIpv6(host: string): boolean {
  if (!host.startsWith("[") || !host.endsWith("]")) return false;
  const ip = host.slice(1, -1);
  return ip === "::1" || /^f[cd][0-9a-f]{2}:/.test(ip);
}

/**
 * Why a `testEndpoints` entry is refused, or `null`: only `http://` to a
 * private IP literal or a single-label host name passes.
 */
export function testEndpointProblem(url: unknown): string | null {
  const u = baseUrl(url);
  if (typeof u === "string") return u;
  if (u.protocol !== "http:") {
    return "must be http:// (to a private IP or a single-label host)";
  }
  const host = u.hostname;
  if (privateIpv4(host) || privateIpv6(host)) return null;
  // No dot: a number would have been parsed into an address already.
  if (SINGLE_LABEL.test(host)) return null;
  return `must name a private IP or a single-label host, not "${host}"`;
}

/**
 * What error text must never keep of an endpoint: the endpoint, and its
 * path when that is long enough to be a key (a stand-in's secret path, say;
 * a short one such as `/v1` is ordinary text). None without an endpoint.
 */
export function endpointSecrets(endpoint: string | undefined): string[] {
  if (endpoint === undefined || endpoint === "") return [];
  let path = "";
  try {
    path = new URL(endpoint).pathname.replace(/\/+$/, "");
  } catch {
    // Not a URL: the string itself is still scrubbed.
  }
  return path.length >= 8 ? [endpoint, path] : [endpoint];
}
