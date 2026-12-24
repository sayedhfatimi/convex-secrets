import type { SecretsOptions } from "./convexTypes.js";
import { testEndpointProblem } from "./endpoints.js";
import { SecretsError, type SecretsErrorFields } from "./errors.js";
import {
  CONTEXT_PREFIX,
  type Credentials,
  type KeyringConfig,
  MAX_CONTEXT_CHARS,
  MAX_CONTEXT_ENTRIES,
  MAX_NAME_CHARS,
  type Purpose,
  type SecretsConfig,
} from "./types.js";

/** Name rules for keyrings, tenants, groups and secrets, and the options check. */

function invalid(message: string, keyring?: string): never {
  throw new SecretsError(
    "invalid_argument",
    message,
    keyring === undefined ? {} : { keyring },
  );
}

// ---------------------------------------------------------------------------
// Keyrings
// ---------------------------------------------------------------------------

const KEYRING_NAME = /^[a-z][a-z0-9-]{0,31}$/;

export const isKeyringName = (name: unknown): name is string =>
  typeof name === "string" && KEYRING_NAME.test(name);

export function assertKeyringName(name: unknown): asserts name is string {
  if (!isKeyringName(name)) {
    invalid(
      "a keyring name is a lowercase letter then up to 31 lowercase letters, digits or hyphens",
    );
  }
}

/**
 * The key a keyring's new wraps go under, as `config` declares it, in a
 * form two configs' declarations compare by: its kind, and for a KMS
 * keyring its `keyId`. An env declaration names no key (its versions are in
 * `SECRETS_KEKS`), so two env declarations never differ. Credentials
 * handles, which may differ between deploys, and fixed context are not
 * part of it. Null when `config` doesn't declare the keyring.
 */
export function keyringTarget(
  config: Pick<SecretsConfig, "keyrings">,
  keyring: string,
): string | null {
  if (!Object.hasOwn(config.keyrings, keyring)) return null;
  const decl = config.keyrings[keyring] as KeyringConfig;
  return decl.kek === "aws-kms" ? `aws-kms ${decl.keyId}` : decl.kek;
}

// ---------------------------------------------------------------------------
// Tenants, groups and secret names
// ---------------------------------------------------------------------------

// Refused: control characters (C0, DEL, C1), lone surrogates, line and
// paragraph separators, every invisible format character (\p{Cf}: the bidi
// controls, the zero-width characters, the soft hyphen, the tag characters
// and more), unassigned code points (\p{Cn}, as the runtime's Unicode
// version has it) and the invisible characters outside those categories,
// U+034F, U+115F, U+1160, U+17B4, U+17B5, U+3164 and U+FFA0. Any of these
// can make a name display as another or as nothing. Refusing U+200C/D also
// refuses them where a script or an emoji sequence joins with them.
// Variation selectors are allowed on purpose, though invisible: emoji need
// U+FE0F. The `u` flag makes the regex match code points, so it sees those
// outside the BMP.
const NOT_PRINTABLE =
  /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Cf}\p{Cn}]|\u034f|\u115f|\u1160|\u17b4|\u17b5|\u3164|\uffa0/u;

/** Why `value` is not a valid tenant, group or secret name, or null. Never echoes it. */
export function identifierProblem(what: string, value: unknown): string | null {
  if (typeof value !== "string") return `${what} must be a string`;
  // Counted in code points, so an emoji is one character.
  const length = [...value].length;
  if (length < 1 || length > MAX_NAME_CHARS || NOT_PRINTABLE.test(value)) {
    return `${what} must be 1–${MAX_NAME_CHARS} printable characters, with no control characters`;
  }
  return null;
}

const assertIdentifier = (what: string, value: unknown) => {
  const problem = identifierProblem(what, value);
  if (problem !== null) invalid(problem);
};

export function assertTenant(tenant: unknown): asserts tenant is string {
  assertIdentifier("a tenant", tenant);
}

export function assertGroupName(group: unknown): asserts group is string {
  assertIdentifier("a group name", group);
}

export function assertSecretName(name: unknown): asserts name is string {
  assertIdentifier("a secret name", name);
}

// ---------------------------------------------------------------------------
// KMS key ARNs and fixed context
// ---------------------------------------------------------------------------

const KEY_ARN =
  /^arn:aws:kms:([a-z]{2}(?:-[a-z]+)+-\d{1,2}):(\d{12}):key\/((?:mrk-[0-9a-f]{32})|(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))$/;

export type ParsedKeyArn = { region: string; account: string; keyId: string };

/**
 * A KMS key ARN's region, account and key id. Only key ARNs in the `aws`
 * partition (the host is `kms.<region>.amazonaws.com`): an alias can be
 * repointed, so alias ARNs are refused, and so are bare key ids, which name
 * no region. Multi-Region (`mrk-`) keys are accepted.
 */
export function parseKeyArn(arn: unknown): ParsedKeyArn {
  if (typeof arn === "string") {
    const m = KEY_ARN.exec(arn);
    if (m)
      return {
        region: m[1] as string,
        account: m[2] as string,
        keyId: m[3] as string,
      };
  }
  const shape = "arn:aws:kms:<region>:<12-digit account>:key/<key id>";
  if (typeof arn !== "string" || arn === "")
    invalid(`a KMS key must be a key ARN, ${shape}`);
  const s = arn as string;
  if (/^arn:[^:]*:kms:[^:]*:[^:]*:alias\//.test(s) || s.startsWith("alias/")) {
    invalid(
      `a KMS alias can be repointed, so use the key ARN (${shape}), not an alias`,
    );
  }
  if (/^arn:/.test(s) && !s.startsWith("arn:aws:")) {
    invalid(`only KMS keys in the aws partition are supported (${shape})`);
  }
  if (!s.startsWith("arn:"))
    invalid(`a bare key id names no region: use the key ARN, ${shape}`);
  return invalid(`a KMS key must be a key ARN, ${shape}`);
}

// ---------------------------------------------------------------------------
// The credentials callback's answer
// ---------------------------------------------------------------------------

/**
 * The purposes that choose a target key, for which a `keyArn` in the
 * callback's answer (a tenant's own key) is honoured. Never `unwrap`, which
 * pins the ARN stored with the group (D1), nor anything else.
 */
const TARGET_PURPOSES: ReadonlySet<Purpose> = new Set<Purpose>([
  "generate",
  "wrap",
  "rewrap",
]);

const isText = (x: unknown): x is string => typeof x === "string" && x !== "";

// A credential with a control character in it, or with whitespace before
// or after it (a pasted newline, a stray space), would fail signing with an
// error that quotes it, or at AWS as a signature mismatch that names nothing.
const SPOILED = /\p{Cc}|^\s|\s$/u;

/**
 * Whether `x` can be an AWS access key id, secret or session token: a
 * non-empty string with no control character and no whitespace before or
 * after it. The one rule `readCredentials` and the KMS provider share.
 */
export const isCredential = (x: unknown): x is string =>
  isText(x) && !SPOILED.test(x);

/**
 * A credentials callback's (non-null) answer for one call, checked, as the
 * provider gets it: only the known fields, so nothing else the callback
 * returned travels on. Never echoes a value.
 *
 * - No non-empty `accessKeyId` and `secretAccessKey`, or an empty or
 *   non-string `sessionToken`, or any of the three holding a control
 *   character or starting or ending with whitespace: `credentials_failed`.
 * - `keyArn` is kept only for `generate`, `wrap` and `rewrap`, and then
 *   must be a key ARN (`parseKeyArn`: an alias can be repointed), else
 *   `invalid_argument` naming the keyring, never the ARN. For any other
 *   purpose it is dropped unread, so a misconfigured tenant key can't break
 *   reads.
 */
export function readCredentials(
  answer: unknown,
  purpose: Purpose,
  fields: SecretsErrorFields & { keyring: string },
): Credentials {
  const { keyring } = fields;
  const c = (
    typeof answer === "object" && answer !== null ? answer : {}
  ) as Record<string, unknown>;
  if (
    !isCredential(c.accessKeyId) ||
    !isCredential(c.secretAccessKey) ||
    (c.sessionToken !== undefined && !isCredential(c.sessionToken))
  ) {
    throw new SecretsError(
      "credentials_failed",
      `the credentials callback of keyring "${keyring}" returned no usable AWS credentials: an access key id and secret are needed, and none of them, nor a session token, may hold a control character or start or end with whitespace`,
      fields,
    );
  }
  const out: Credentials = {
    accessKeyId: c.accessKeyId,
    secretAccessKey: c.secretAccessKey,
  };
  if (c.sessionToken !== undefined) out.sessionToken = c.sessionToken;
  if (c.keyArn !== undefined && TARGET_PURPOSES.has(purpose)) {
    try {
      parseKeyArn(c.keyArn);
    } catch (e) {
      // `parseKeyArn` names the expected shape, never the value.
      const why = e instanceof SecretsError ? `: ${e.message}` : "";
      throw new SecretsError(
        "invalid_argument",
        `keyring "${keyring}": the credentials callback returned a keyArn that is not a KMS key ARN${why}`,
        fields,
      );
    }
    out.keyArn = c.keyArn as string;
  }
  return out;
}

const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;

/** Why a KMS keyring's fixed `context` is refused, or null. */
export function fixedContextProblem(context: unknown): string | null {
  if (
    typeof context !== "object" ||
    context === null ||
    Array.isArray(context)
  ) {
    return "context must be an object of strings";
  }
  const entries = Object.entries(context);
  if (entries.length > MAX_CONTEXT_ENTRIES) {
    return `context has ${entries.length} entries; the limit is ${MAX_CONTEXT_ENTRIES}`;
  }
  // Entries are named by position (1-based), never by key or value.
  // IAM matches context key names case-insensitively, so keys are compared
  // lower-cased (they are ASCII by the time they are compared).
  const seen = new Map<string, number>();
  for (const [i, [key, value]] of entries.entries()) {
    const entry = `context entry ${i + 1}`;
    if (!PRINTABLE_ASCII.test(key) || key.length > MAX_CONTEXT_CHARS) {
      return `${entry}: its key must be 1–${MAX_CONTEXT_CHARS} printable ASCII characters`;
    }
    if (
      key.startsWith("$") ||
      key.startsWith("_") ||
      key.toLowerCase().startsWith(CONTEXT_PREFIX)
    ) {
      return `${entry}: its key may not start with "$", "_" or "${CONTEXT_PREFIX}" in any letter case ("${CONTEXT_PREFIX}" is the component's own)`;
    }
    const folded = key.toLowerCase();
    const first = seen.get(folded);
    if (first !== undefined) {
      return `${entry}: its key differs only by letter case from that of entry ${first}; IAM matches context key names case-insensitively`;
    }
    seen.set(folded, i + 1);
    if (typeof value !== "string" || [...value].length > MAX_CONTEXT_CHARS) {
      return `${entry}: its value must be a string of at most ${MAX_CONTEXT_CHARS} characters`;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// The app's options
// ---------------------------------------------------------------------------

const isObject = (x: unknown): x is Record<string, unknown> =>
  typeof x === "object" && x !== null && !Array.isArray(x);

/**
 * A Convex function reference as `createFunctionHandle` takes it: a
 * function's name or handle string, or a reference object (`internal.x.y`,
 * `makeFunctionReference`, a component's reference). Read by the symbols
 * Convex marks them with, so this module imports no `convex`.
 */
function isFunctionReference(x: unknown): boolean {
  if (typeof x === "string") return x !== "";
  if ((typeof x !== "object" && typeof x !== "function") || x === null) {
    return false;
  }
  const r = x as Record<symbol, unknown>;
  return (
    typeof r[Symbol.for("functionName")] === "string" ||
    typeof r[Symbol.for("toReferencePath")] === "string"
  );
}

const releasableOk = (decl: Record<string, unknown>) =>
  decl.releasable === undefined || typeof decl.releasable === "boolean";

/**
 * Checks the app's options, as `new Secrets(…)` receives them, and throws
 * `invalid_argument` naming the keyring at fault. Never echoes a value.
 */
export function validateOptions(options: SecretsOptions): void {
  if (!isObject(options) || !isObject(options.keyrings)) {
    invalid("options must have a keyrings object");
  }
  const names = Object.keys(options.keyrings);
  if (names.length === 0) invalid("declare at least one keyring");
  for (const name of names) {
    assertKeyringName(name);
    const decl: unknown = options.keyrings[name];
    if (!isObject(decl)) invalid(`keyring ${name} must be an object`, name);
    const d = decl as Record<string, unknown>;
    if (!releasableOk(d))
      invalid(`keyring ${name}: releasable must be a boolean`, name);
    if (d.kek === "env") continue;
    if (d.kek !== "aws-kms")
      invalid(`keyring ${name}: kek must be "env" or "aws-kms"`, name);
    try {
      parseKeyArn(d.keyId);
    } catch (e) {
      if (e instanceof SecretsError)
        invalid(`keyring ${name}: ${e.message}`, name);
      throw e;
    }
    const c = d.credentials;
    const hasQuery = isObject(c) && c.query !== undefined;
    const hasAction = isObject(c) && c.action !== undefined;
    if (hasQuery === hasAction) {
      invalid(
        `keyring ${name}: credentials must give exactly one of query or action`,
        name,
      );
    }
    const ref = (c as Record<string, unknown>)[hasQuery ? "query" : "action"];
    if (!isFunctionReference(ref)) {
      invalid(
        `keyring ${name}: credentials.${hasQuery ? "query" : "action"} must be a function reference`,
        name,
      );
    }
    if (d.context !== undefined) {
      const problem = fixedContextProblem(d.context);
      if (problem !== null) invalid(`keyring ${name}: ${problem}`, name);
    }
  }
  if (options.testEndpoints !== undefined) {
    if (!isObject(options.testEndpoints))
      invalid("testEndpoints must be an object");
    for (const [name, url] of Object.entries(options.testEndpoints)) {
      if (!Object.hasOwn(options.keyrings, name)) {
        invalid(
          `testEndpoints names keyring ${name}, which is not declared`,
          name,
        );
      }
      // An env keyring makes no calls for an endpoint to replace.
      if (options.keyrings[name]?.kek !== "aws-kms") {
        invalid(
          `testEndpoints names keyring ${name}, which is not a KMS keyring`,
          name,
        );
      }
      const problem = testEndpointProblem(url);
      if (problem !== null) invalid(`testEndpoints.${name} ${problem}`, name);
    }
  }
}
