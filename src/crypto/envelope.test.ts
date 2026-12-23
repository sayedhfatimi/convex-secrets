/// <reference types="vite/client" />
import { describe, expect, test } from "vitest";
import * as entry from "../envelope.js";
import { SecretsError } from "../shared/errors.js";
import type { ReleasedKey, SealedGroup, SecretRef } from "../shared/types.js";
import { fromBase64, toBase64 } from "./bytes.js";
import {
  FORMAT_VERSION,
  generateDek,
  openSealed,
  openValue,
  sealValue,
  unwrapDek,
  wrapDek,
} from "./envelope.js";

const ref: SecretRef = { tenant: "t1", group: "user:abc", name: "bybit-key" };
const binding = { tenant: "t1", group: "user:abc", keyring: "users" };
const SECRET = "sk_live_correct-horse-battery-staple";

/** The error `p` rejects with, which must be a `SecretsError`. */
async function failure(p: Promise<unknown>): Promise<SecretsError> {
  const e = await p.then(
    () => {
      throw new Error("expected a rejection");
    },
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(SecretsError);
  return e as SecretsError;
}

/** Asserts `e` is `integrity` and carries none of the given secrets. */
function expectIntegrity(e: SecretsError, ...secrets: string[]) {
  expect(e.code).toBe("integrity");
  const text = `${e.message} ${JSON.stringify({ ...e })}`;
  for (const s of secrets) expect(text).not.toContain(s);
}

const flip = (b64: string, at: number) => {
  const b = fromBase64(b64);
  b[at] = (b[at] ?? 0) ^ 0x01;
  return toBase64(b);
};

describe("values", () => {
  test("round trip", async () => {
    const dek = await generateDek();
    for (const plain of [SECRET, "", "pässwörd ✓ 🔑", "x".repeat(32 * 1024)]) {
      const sealed = await sealValue(dek, ref, plain);
      expect(await openValue(dek, ref, sealed)).toBe(plain);
    }
    const noTenant = { group: "instance", name: "resend-api-key" };
    const sealed = await sealValue(dek, noTenant, SECRET);
    expect(await openValue(dek, noTenant, sealed)).toBe(SECRET);
  });

  test("layout is version, nonce, ciphertext, tag", async () => {
    const dek = await generateDek();
    const bytes = fromBase64(await sealValue(dek, ref, "abc"));
    expect(bytes[0]).toBe(FORMAT_VERSION);
    expect(bytes.length).toBe(1 + 12 + 3 + 16);
  });

  test("fresh nonce each seal", async () => {
    const dek = await generateDek();
    const a = fromBase64(await sealValue(dek, ref, SECRET));
    const b = fromBase64(await sealValue(dek, ref, SECRET));
    expect(toBase64(a.slice(1, 13))).not.toBe(toBase64(b.slice(1, 13)));
    expect(toBase64(a)).not.toBe(toBase64(b));
  });

  test("moved value fails", async () => {
    const dek = await generateDek();
    const sealed = await sealValue(dek, ref, SECRET);
    const elsewhere: SecretRef[] = [
      { ...ref, name: "bluesky" },
      { ...ref, group: "user:xyz" },
      { ...ref, tenant: "t2" },
      { group: ref.group, name: ref.name },
    ];
    for (const other of elsewhere) {
      const e = await failure(openValue(dek, other, sealed));
      expectIntegrity(e, SECRET, toBase64(dek));
      expect(e.group).toBe(other.group);
      expect(e.secretName).toBe(other.name);
      expect(e.tenant).toBe(other.tenant);
    }
    // A value under another DEK fails too.
    const e = await failure(openValue(await generateDek(), ref, sealed));
    expectIntegrity(e, SECRET);
  });

  test("truncated and wrong-version input is integrity", async () => {
    const dek = await generateDek();
    const sealed = await sealValue(dek, ref, SECRET);
    const bytes = fromBase64(sealed);
    const wrongVersion = bytes.slice();
    wrongVersion[0] = 2;
    const bad = [
      "",
      "not base64!",
      toBase64(bytes.slice(0, 28)),
      toBase64(bytes.slice(0, bytes.length - 1)),
      toBase64(wrongVersion),
      flip(sealed, 5),
      flip(sealed, bytes.length - 1),
    ];
    for (const b of bad) {
      expectIntegrity(await failure(openValue(dek, ref, b)), SECRET);
    }
  });
});

describe("data keys", () => {
  test("generateDek makes a fresh 32-byte key", async () => {
    const a = await generateDek();
    const b = await generateDek();
    expect(a).toBeInstanceOf(Uint8Array);
    expect(a.length).toBe(32);
    expect(toBase64(a)).not.toBe(toBase64(b));
  });

  test("wrap and unwrap round trip", async () => {
    const kek = await generateDek();
    const dek = await generateDek();
    const wrapped = await wrapDek(kek, binding, 3, dek);
    expect(fromBase64(wrapped).length).toBe(1 + 12 + 32 + 16);
    expect(toBase64(await unwrapDek(kek, binding, 3, wrapped))).toBe(
      toBase64(dek),
    );
    const noTenant = { group: "instance", keyring: "app" };
    const w2 = await wrapDek(kek, noTenant, 1, dek);
    expect(toBase64(await unwrapDek(kek, noTenant, 1, w2))).toBe(toBase64(dek));
  });

  test("moved wrapped dek fails", async () => {
    const kek = await generateDek();
    const dek = await generateDek();
    const wrapped = await wrapDek(kek, binding, 3, dek);
    const cases: [
      typeof binding | { group: string; keyring: string },
      number,
    ][] = [
      [{ ...binding, keyring: "other" }, 3],
      [binding, 4],
      [{ ...binding, group: "user:xyz" }, 3],
      [{ ...binding, tenant: "t2" }, 3],
      [{ group: binding.group, keyring: binding.keyring }, 3],
    ];
    for (const [b, version] of cases) {
      const e = await failure(unwrapDek(kek, b, version, wrapped));
      expectIntegrity(e, toBase64(dek), toBase64(kek));
      expect(e.group).toBe(b.group);
      expect(e.keyring).toBe(b.keyring);
      expect(e.secretName).toBeUndefined();
    }
    const e = await failure(
      unwrapDek(await generateDek(), binding, 3, wrapped),
    );
    expectIntegrity(e, toBase64(dek));
  });

  test("truncated and wrong-version wrapped dek is integrity", async () => {
    const kek = await generateDek();
    const wrapped = await wrapDek(kek, binding, 3, await generateDek());
    const bytes = fromBase64(wrapped);
    const wrongVersion = bytes.slice();
    wrongVersion[0] = 0;
    for (const b of [
      "",
      "%%%",
      toBase64(bytes.slice(0, 20)),
      toBase64(wrongVersion),
      flip(wrapped, 20),
    ]) {
      expectIntegrity(await failure(unwrapDek(kek, binding, 3, b)));
    }
  });

  test("a key of the wrong length is refused, naming no key", async () => {
    const short = new Uint8Array(16);
    const e = await failure(sealValue(short, ref, SECRET));
    expect(e.code).toBe("invalid_argument");
    expect(e.message).not.toContain(SECRET);
    const e2 = await failure(wrapDek(short, binding, 1, await generateDek()));
    expect(e2.code).toBe("invalid_argument");
  });
});

describe("openSealed", () => {
  async function group() {
    const dek = await generateDek();
    const at = { tenant: "t1", group: "user:abc" };
    const values = { "bybit-key": "k-123", "bybit-secret": "s-456", empty: "" };
    const secrets = await Promise.all(
      Object.entries(values).map(async ([name, value]) => ({
        name,
        ciphertext: await sealValue(dek, { ...at, name }, value),
        updatedAt: 1,
      })),
    );
    const sealed: SealedGroup = {
      ...at,
      formatVersion: 1,
      dekVersion: 2,
      secrets,
    };
    const released: ReleasedKey = {
      dek: toBase64(dek),
      dekVersion: 2,
      formatVersion: 1,
    };
    return { values, sealed, released };
  }

  test("openSealed opens a group", async () => {
    const { values, sealed, released } = await group();
    expect(await openSealed(released, sealed)).toEqual(values);
    const empty = await openSealed(released, { ...sealed, secrets: [] });
    expect(empty).toEqual({});
  });

  test("openSealed refuses a dekVersion mismatch", async () => {
    const { sealed, released } = await group();
    const e = await failure(openSealed({ ...released, dekVersion: 1 }, sealed));
    expectIntegrity(e, released.dek, "k-123");
    expect(e.group).toBe("user:abc");
    expect(e.tenant).toBe("t1");
  });

  test("openSealed refuses a formatVersion mismatch", async () => {
    const { sealed, released } = await group();
    const wrong = { ...sealed, formatVersion: 2 } as unknown as SealedGroup;
    expectIntegrity(await failure(openSealed(released, wrong)));
    const wrongKey = {
      ...released,
      formatVersion: 2,
    } as unknown as ReleasedKey;
    expectIntegrity(await failure(openSealed(wrongKey, sealed)));
  });

  test("openSealed refuses a row moved into the group", async () => {
    const { sealed, released } = await group();
    const [first, second] = sealed.secrets;
    if (!first || !second) throw new Error("fixture");
    const swapped = {
      ...sealed,
      secrets: [{ ...first, ciphertext: second.ciphertext }],
    };
    const e = await failure(openSealed(released, swapped));
    expectIntegrity(e, "k-123", "s-456");
    expect(e.secretName).toBe(first.name);
  });
});

// ---------------------------------------------------------------------------
// The ./envelope entry must load where `convex` is not installed.
// ---------------------------------------------------------------------------

const globbed = import.meta.glob("../**/*.ts", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

/** `path` with `.` and `..` segments folded. */
function normalize(path: string): string {
  const out: string[] = [];
  for (const seg of path.split("/")) {
    if (seg === "." || seg === "") continue;
    if (seg === ".." && out.length > 0 && out[out.length - 1] !== "..") {
      out.pop();
    } else out.push(seg);
  }
  return out.join("/");
}

/** Every source under `src`, keyed by its path from the repo root (`src/envelope.ts`). */
const sources = Object.fromEntries(
  Object.entries(globbed).map(([k, v]) => [normalize(`src/crypto/${k}`), v]),
);

/** Every module specifier in `text`: static imports and re-exports (type-only too), side-effect and dynamic imports. */
function specifiers(text: string): string[] {
  const out: string[] = [];
  const patterns = [
    /\b(?:import|export)\s+(?:type\s+)?[^'"`;]*?\sfrom\s*["']([^"']+)["']/g,
    /\bimport\s*["']([^"']+)["']/g,
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g,
  ];
  for (const re of patterns) {
    for (const m of text.matchAll(re)) if (m[1]) out.push(m[1]);
  }
  return out;
}

/** A relative specifier in `from` (a repo path) as a repo path, `.js` read as `.ts`. */
function resolve(from: string, spec: string): string {
  const dir = from.split("/").slice(0, -1).join("/");
  return normalize(`${dir}/${spec}`).replace(/\.js$/, ".ts");
}

describe("the envelope entry", () => {
  test("envelope has no convex import", () => {
    const start = "src/envelope.ts";
    const reached = new Set<string>();
    const bare: string[] = [];
    const queue = [start];
    while (queue.length > 0) {
      const file = queue.shift() as string;
      if (reached.has(file)) continue;
      const text = sources[file];
      if (text === undefined) throw new Error(`${file} was not loaded`);
      reached.add(file);
      for (const spec of specifiers(text)) {
        if (spec.startsWith(".")) queue.push(resolve(file, spec));
        else bare.push(`${file} imports ${spec}`);
      }
    }
    // The walk really happened: the entry reaches the crypto core and the contract.
    expect(reached).toContain("src/crypto/envelope.ts");
    expect(reached).toContain("src/shared/errors.ts");
    expect(reached).toContain("src/shared/types.ts");
    expect(bare.filter((b) => /imports convex(\/|$)/.test(b))).toEqual([]);
    // Nothing outside this package at all (WebCrypto is a global, not `node:crypto`).
    expect(bare).toEqual([]);
    // Nor the provider port, whose declarations name `fetch`.
    expect([...reached].filter((f) => f.startsWith("src/providers/"))).toEqual(
      [],
    );
  });

  test("the entry's errors are its own SecretsError", async () => {
    expect(Object.keys(entry).sort()).toEqual(
      [
        "FORMAT_VERSION",
        "SecretsError",
        "openSealed",
        "openValue",
        "sealValue",
      ].sort(),
    );
    const dek = await generateDek();
    const sealed = await entry.sealValue(dek, ref, SECRET);
    const e = await entry
      .openValue(dek, { ...ref, name: "other" }, sealed)
      .catch((err: unknown) => err);
    expect(e).toBeInstanceOf(entry.SecretsError);
    expect((e as SecretsError).code).toBe("integrity");
  });

  test("only the vectors import the fixed-nonce internals", () => {
    const internal = /\b(?:sealWithNonce|wrapDekWithNonce)\b/;
    const importsInternal = (text: string) =>
      [
        ...text.matchAll(
          /\b(?:import|export)\s+(?:type\s+)?\{([^}]*)\}\s*from\s*["'][^"']+["']/g,
        ),
      ].some((m) => internal.test(m[1] ?? ""));
    const importers = Object.entries(sources)
      .filter(([, text]) => importsInternal(text))
      .map(([file]) => file);
    // The scan sees the one allowed importer, so an empty list elsewhere means something.
    expect(importers).toEqual(["src/crypto/vectors.test.ts"]);
  });

  test("the specifier scan sees every form", () => {
    const text = [
      'import { a } from "convex/values";',
      'import type { B } from "convex/server";',
      'export { c } from "./c.js";',
      'export type { D } from "../d.js";',
      'export * from "convex";',
      'import "./side.js";',
      'const e = await import("./lazy.js");',
      "import {\n  f,\n  type G,\n} from './multi.js';",
    ].join("\n");
    expect(specifiers(text).sort()).toEqual(
      [
        "convex/values",
        "convex/server",
        "./c.js",
        "../d.js",
        "convex",
        "./side.js",
        "./lazy.js",
        "./multi.js",
      ].sort(),
    );
    expect(resolve("src/envelope.ts", "./crypto/envelope.js")).toBe(
      "src/crypto/envelope.ts",
    );
    expect(resolve("src/crypto/envelope.ts", "../shared/types.js")).toBe(
      "src/shared/types.ts",
    );
    expect(sources["src/envelope.ts"]).toBeDefined();
  });
});
