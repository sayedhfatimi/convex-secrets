import { type FunctionReference, makeFunctionReference } from "convex/server";
import { describe, expect, test } from "vitest";
import type { KeyringDecl, SecretsOptions } from "./convexTypes.js";
import { SecretsError } from "./errors.js";
import {
  assertGroupName,
  assertKeyringName,
  assertSecretName,
  assertTenant,
  fixedContextProblem,
  identifierProblem,
  isKeyringName,
  keyringTarget,
  parseKeyArn,
  readCredentials,
  validateOptions,
} from "./names.js";
import type { Credentials, CredentialsArgs, KeyringConfig } from "./types.js";

const ARN =
  "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const MRK =
  "arn:aws:kms:eu-west-2:444455556666:key/mrk-1234abcd12ab34cd56ef1234567890ab";

const credentialsRef = "secrets:awsCredentials" as unknown as FunctionReference<
  "query",
  "internal",
  CredentialsArgs,
  Credentials | null
>;

const kms = (over: Partial<Extract<KeyringDecl, { kek: "aws-kms" }>> = {}) =>
  ({
    kek: "aws-kms",
    keyId: ARN,
    credentials: { query: credentialsRef },
    ...over,
  }) as KeyringDecl;

/** The code a call throws, or "ok". */
function codeOf(fn: () => unknown): string {
  try {
    fn();
    return "ok";
  } catch (e) {
    if (e instanceof SecretsError) return e.code;
    throw e;
  }
}

// Invisible characters no name may hold: both ends of each range.
const INVISIBLE = [
  0x00ad, // soft hyphen
  0x034f, // combining grapheme joiner
  0x115f, // Hangul choseong filler
  0x1160, // Hangul jungseong filler
  0x17b4, // Khmer inherent vowels
  0x17b5,
  0x180e, // Mongolian vowel separator
  0x2061,
  0x2063, // invisible separator
  0x2064,
  0x2065, // unassigned
  0x206a,
  0x206f,
  0x3164, // Hangul filler
  0xffa0, // halfwidth Hangul filler
  0xfff9,
  0xfffb,
  0xe0001, // language tag
  0xe0020, // tag characters, outside the BMP
  0xe007f,
  0xe0080, // unassigned, outside the BMP
].map((point) => ({
  label: `U+${point.toString(16).toUpperCase().padStart(4, "0")}`,
  name: `user:abc${String.fromCodePoint(point)}`,
}));

const options = (keyrings: Record<string, KeyringDecl>, extra = {}) =>
  ({ keyrings, ...extra }) as SecretsOptions;

describe("names", () => {
  test("keyring name rule", () => {
    for (const ok of [
      "app",
      "users",
      "a",
      "a-1",
      "k8s-prod",
      `a${"b".repeat(31)}`,
    ]) {
      expect(isKeyringName(ok), ok).toBe(true);
      expect(codeOf(() => assertKeyringName(ok))).toBe("ok");
    }
    for (const bad of [
      "",
      "App",
      "1app",
      "-app",
      "app_1",
      "app.1",
      "app 1",
      "äpp",
      `a${"b".repeat(32)}`,
    ]) {
      expect(isKeyringName(bad), bad).toBe(false);
      expect(
        codeOf(() => assertKeyringName(bad)),
        bad,
      ).toBe("invalid_argument");
    }
    expect(
      codeOf(() => validateOptions(options({ App: { kek: "env" } }))),
    ).toBe("invalid_argument");
    expect(
      codeOf(() => validateOptions(options({ app: { kek: "env" } }))),
    ).toBe("ok");
  });

  test("tenant/group/name length and control chars", () => {
    const asserts = [assertTenant, assertGroupName, assertSecretName];
    for (const assert of asserts) {
      for (const ok of [
        "a",
        "user:abc",
        "bybit-key",
        "Ünïcødé 名前",
        "한글",
        "😀 ❤️",
        "x".repeat(128),
        "😀".repeat(128),
      ]) {
        expect(
          codeOf(() => assert(ok)),
          ok,
        ).toBe("ok");
      }
      for (const bad of [
        "",
        "x".repeat(129),
        "😀".repeat(129),
        "tab\there",
        "new\nline",
        "nul\u0000",
        "del\u007f",
        "c1\u0085",
        "line\u2028sep",
        "lone\ud800surrogate",
        "bidi\u202eoverride",
        "rlm\u200f",
        "lrm\u200e",
        "embed\u202a",
        "isolate\u2066",
        "pop\u2069",
        "alm\u061c",
        "zwsp\u200b",
        "zwnj\u200c",
        "zwj\u200d",
        "wj\u2060",
        "bom\ufeff",
      ]) {
        expect(
          codeOf(() => assert(bad)),
          JSON.stringify(bad),
        ).toBe("invalid_argument");
      }
    }
  });

  test("tenant/group/name/purpose refuse invisible characters", () => {
    for (const { label, name } of INVISIBLE) {
      for (const assert of [assertTenant, assertGroupName, assertSecretName]) {
        expect(
          codeOf(() => assert(name)),
          label,
        ).toBe("invalid_argument");
      }
      const problem = identifierProblem("a purpose", name);
      expect(problem, label).toMatch(/^a purpose must be/);
      expect(problem, label).not.toContain("user:abc");
    }
  });

  test("errors for bad names never echo the name", () => {
    try {
      assertGroupName("secret\u0000value");
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(SecretsError);
      expect((e as SecretsError).message).not.toContain("secret");
    }
  });

  test("fixed context refuses cs:, $ and _ prefixes and non-ASCII keys", () => {
    expect(
      fixedContextProblem({ instance: "pub_123", "app id": "x" }),
    ).toBeNull();
    expect(fixedContextProblem({})).toBeNull();
    for (const key of [
      "cs:keyring",
      "$id",
      "_id",
      "ïnstance",
      "tab\tkey",
      "del\u007f",
      "",
    ]) {
      expect(
        fixedContextProblem({ [key]: "v" }),
        JSON.stringify(key),
      ).not.toBeNull();
      expect(
        codeOf(() =>
          validateOptions(options({ users: kms({ context: { [key]: "v" } }) })),
        ),
        JSON.stringify(key),
      ).toBe("invalid_argument");
    }
    // at most 8 entries, each key and value at most 128 chars
    const eight = Object.fromEntries(
      Array.from({ length: 8 }, (_, i) => [`k${i}`, "v"]),
    );
    expect(fixedContextProblem(eight)).toBeNull();
    expect(fixedContextProblem({ ...eight, k8: "v" })).not.toBeNull();
    expect(
      fixedContextProblem({ ["k".repeat(128)]: "v".repeat(128) }),
    ).toBeNull();
    expect(fixedContextProblem({ ["k".repeat(129)]: "v" })).not.toBeNull();
    expect(fixedContextProblem({ k: "v".repeat(129) })).not.toBeNull();
    expect(
      codeOf(() =>
        validateOptions(
          options({ users: kms({ context: { instance: "pub_123" } }) }),
        ),
      ),
    ).toBe("ok");
  });

  test("fixed context refuses cs: in any letter case", () => {
    for (const key of ["CS:x", "Cs:x", "cS:x"]) {
      const problem = fixedContextProblem({ ok: "v", [key]: "v" });
      expect(problem, key).toMatch(/context entry 2/);
      expect(problem, key).not.toContain(key);
      expect(
        codeOf(() =>
          validateOptions(options({ users: kms({ context: { [key]: "v" } }) })),
        ),
        key,
      ).toBe("invalid_argument");
    }
  });

  test("fixed context refuses keys that differ only by case", () => {
    const context = { Instance: "a", instance: "b" };
    const problem = fixedContextProblem(context);
    expect(problem).toMatch(/context entry 2:.*of entry 1;/);
    expect(problem?.toLowerCase()).not.toContain("instance");
    const apart = fixedContextProblem({
      Instance: "a",
      ok: "v",
      INSTANCE: "b",
    });
    expect(apart).toMatch(/context entry 3:.*of entry 1;/);
    expect(apart?.toLowerCase()).not.toContain("instance");
    expect(
      codeOf(() => validateOptions(options({ users: kms({ context }) }))),
    ).toBe("invalid_argument");
  });

  test("context problems name the entry by position, never the key", () => {
    const problem = fixedContextProblem({
      ok: "v",
      "cs:secret-key-name": "v",
    });
    expect(problem).toMatch(/context entry 2/);
    expect(problem).not.toContain("secret-key-name");
    const valueProblem = fixedContextProblem({ "my-key": "v".repeat(129) });
    expect(valueProblem).toMatch(/context entry 1/);
    expect(valueProblem).not.toContain("my-key");
  });

  test("keyId refuses alias arn, bare id and non-aws partitions", () => {
    for (const bad of [
      "arn:aws:kms:us-east-1:111122223333:alias/my-key",
      "alias/my-key",
      "1234abcd-12ab-34cd-56ef-1234567890ab",
      "mrk-1234abcd12ab34cd56ef1234567890ab",
      "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "arn:aws-cn:kms:cn-north-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "arn:aws:kms:us-east-1:11112222333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "arn:aws:kms::111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "arn:aws:s3:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      `${ARN} `,
      "",
    ]) {
      expect(
        codeOf(() => parseKeyArn(bad)),
        bad,
      ).toBe("invalid_argument");
      expect(
        codeOf(() => validateOptions(options({ users: kms({ keyId: bad }) }))),
        bad,
      ).toBe("invalid_argument");
    }
  });

  test("keyId parses region and accepts mrk ids", () => {
    expect(parseKeyArn(ARN)).toEqual({
      region: "us-east-1",
      account: "111122223333",
      keyId: "1234abcd-12ab-34cd-56ef-1234567890ab",
    });
    expect(parseKeyArn(MRK)).toEqual({
      region: "eu-west-2",
      account: "444455556666",
      keyId: "mrk-1234abcd12ab34cd56ef1234567890ab",
    });
    expect(parseKeyArn(ARN.replace("us-east-1", "ap-southeast-2")).region).toBe(
      "ap-southeast-2",
    );
    expect(
      codeOf(() => validateOptions(options({ users: kms({ keyId: MRK }) }))),
    ).toBe("ok");
  });
});

describe("readCredentials", () => {
  const FIELDS = { keyring: "users" };
  const KEY_ID = "AKIAIOSFODNN7EXAMPLE";
  const SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
  const TOKEN = "FwoGZXIvYXdzEXAMPLETOKEN+/=";

  test("a clean answer passes, sessionToken kept", () => {
    expect(
      readCredentials(
        { accessKeyId: KEY_ID, secretAccessKey: SECRET, sessionToken: TOKEN },
        "unwrap",
        FIELDS,
      ),
    ).toEqual({
      accessKeyId: KEY_ID,
      secretAccessKey: SECRET,
      sessionToken: TOKEN,
    });
  });

  test("control characters and padding are refused, never echoed", () => {
    const spoil = [
      (v: string) => ` ${v}`,
      (v: string) => `${v} `,
      (v: string) => `${v}\n`,
      (v: string) => `\t${v}`,
      (v: string) => `${v}\r\n`,
      (v: string) => `${v.slice(0, 4)}\u0000${v.slice(4)}`,
      (v: string) => `${v.slice(0, 4)}\u007f${v.slice(4)}`,
      (v: string) => `${v.slice(0, 4)}\u0085${v.slice(4)}`,
      (v: string) => `${v}\u00a0`,
      (v: string) => `\ufeff${v}`,
    ];
    const clean = {
      accessKeyId: KEY_ID,
      secretAccessKey: SECRET,
      sessionToken: TOKEN,
    };
    for (const field of [
      "accessKeyId",
      "secretAccessKey",
      "sessionToken",
    ] as const) {
      for (const [i, f] of spoil.entries()) {
        const answer = { ...clean, [field]: f(clean[field]) };
        let thrown: unknown;
        try {
          readCredentials(answer, "generate", FIELDS);
        } catch (e) {
          thrown = e;
        }
        expect(thrown, `${field} #${i}`).toBeInstanceOf(SecretsError);
        const e = thrown as SecretsError;
        expect(e.code, `${field} #${i}`).toBe("credentials_failed");
        expect(e.keyring).toBe("users");
        for (const v of Object.values(clean)) {
          expect(e.message).not.toContain(v);
          expect(e.message).not.toContain(v.slice(4, 12));
        }
      }
    }
  });
});

describe("validateOptions", () => {
  test("accepts env and kms keyrings together", () => {
    expect(
      codeOf(() =>
        validateOptions(
          options(
            {
              app: { kek: "env" },
              users: kms({
                context: { instance: "pub_123" },
                releasable: true,
              }),
            },
            { testEndpoints: { users: "http://127.0.0.1:4566" } },
          ),
        ),
      ),
    ).toBe("ok");
  });

  test("refuses a malformed declaration", () => {
    const bad: unknown[] = [
      undefined,
      {},
      { keyrings: {} },
      { keyrings: { app: { kek: "vault" } } },
      { keyrings: { app: { kek: "env", releasable: "yes" } } },
      { keyrings: { users: { kek: "aws-kms", keyId: ARN } } },
      {
        keyrings: {
          users: {
            kek: "aws-kms",
            keyId: ARN,
            credentials: { query: credentialsRef, action: credentialsRef },
          },
        },
      },
      { keyrings: { users: { kek: "aws-kms", keyId: ARN, credentials: {} } } },
      { keyrings: { users: kms({ context: { instance: 1 } as never }) } },
    ];
    for (const o of bad) {
      expect(
        codeOf(() => validateOptions(o as SecretsOptions)),
        JSON.stringify(o),
      ).toBe("invalid_argument");
    }
  });

  test("testEndpoints must name declared keyrings", () => {
    expect(
      codeOf(() =>
        validateOptions(
          options(
            { users: kms() },
            { testEndpoints: { other: "http://127.0.0.1:4566" } },
          ),
        ),
      ),
    ).toBe("invalid_argument");
  });

  test("testEndpoints refuses an env keyring and a public host", () => {
    for (const [keyrings, url] of [
      [{ app: { kek: "env" } as KeyringDecl }, "http://127.0.0.1:4566"],
      [{ users: kms() }, "https://kms.us-east-1.amazonaws.com"],
      [{ users: kms() }, 4566 as unknown as string],
    ] as const) {
      const name = Object.keys(keyrings)[0] as string;
      expect(
        codeOf(() =>
          validateOptions(
            options(keyrings, { testEndpoints: { [name]: url } }),
          ),
        ),
        `${name} ${url}`,
      ).toBe("invalid_argument");
    }
  });

  test("a credentials handle must be a function reference", () => {
    for (const ref of [null, "", 7, {}, { name: "x" }]) {
      for (const side of ["query", "action"]) {
        expect(
          codeOf(() =>
            validateOptions(
              options({
                users: kms({ credentials: { [side]: ref } as never }),
              }),
            ),
          ),
          `${side} ${JSON.stringify(ref)}`,
        ).toBe("invalid_argument");
      }
    }
    // A name string, a reference object and a component reference pass.
    const component = { [Symbol.for("toReferencePath")]: "_reference/x" };
    for (const ref of [
      credentialsRef,
      makeFunctionReference<"query">("secrets:awsCredentials"),
      component,
    ]) {
      expect(
        codeOf(() =>
          validateOptions(
            options({ users: kms({ credentials: { query: ref as never } }) }),
          ),
        ),
      ).toBe("ok");
    }
  });
});

describe("keyringTarget", () => {
  const kmsAt = (
    keyId: string,
    over: Partial<Extract<KeyringConfig, { kek: "aws-kms" }>> = {},
  ): KeyringConfig => ({
    kek: "aws-kms",
    keyId,
    credentials: { kind: "query", handle: "h1" },
    ...over,
  });
  const of = (decl: KeyringConfig) =>
    keyringTarget({ keyrings: { k: decl } }, "k");

  test("a KMS keyring is its key; handles, context and releasable aren't part of it", () => {
    expect(of(kmsAt(ARN))).toBe(of(kmsAt(ARN, { releasable: true })));
    expect(of(kmsAt(ARN))).toBe(
      of(
        kmsAt(ARN, {
          credentials: { kind: "action", handle: "h2" },
          context: { app: "demo" },
        }),
      ),
    );
    expect(of(kmsAt(ARN))).not.toBe(of(kmsAt(MRK)));
  });

  test("env declarations never differ; a kind change does", () => {
    expect(of({ kek: "env" })).toBe(of({ kek: "env", releasable: true }));
    expect(of({ kek: "env" })).not.toBe(of(kmsAt(ARN)));
  });

  test("an undeclared keyring is null", () => {
    expect(keyringTarget({ keyrings: {} }, "k")).toBe(null);
    expect(keyringTarget({ keyrings: {} }, "toString")).toBe(null);
  });
});
