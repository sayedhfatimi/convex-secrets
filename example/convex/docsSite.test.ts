/// <reference types="vite/client" />
import { describe, expect, test } from "vitest";

// Follows convex-fleet 0.6.0 (example/convex/docsSite.test.ts), same
// author, Apache-2.0.

/**
 * The docs site's own gates (it is cloned from its siblings' sites, and its
 * checks accept less than GitHub's renderer does), plus the status of the
 * AWS KMS keyring: supported since its live test of 2026-12-24, with what
 * that test didn't prove kept in view.
 */

const raw = (glob: Record<string, unknown>) => glob as Record<string, string>;

const pages = raw(
  import.meta.glob(["../../README.md", "../../docs/**/*.md"], {
    query: "?raw",
    import: "default",
    eager: true,
  }),
);
const changelog = Object.values(
  raw(
    import.meta.glob("../../CHANGELOG.md", {
      query: "?raw",
      import: "default",
      eager: true,
    }),
  ),
)[0];

const repoPath = (path: string) => path.replace(/^(\.\.\/)+/, "");
const docsPages = Object.entries(pages).filter(([path]) =>
  repoPath(path).startsWith("docs/"),
);

/** The text outside code fences. */
const prose = (markdown: string) => markdown.replace(/^```[\s\S]*?^```$/gm, "");

/** GitHub's heading slug: lower-case, anything but letters, digits, `-` and `_` dropped, spaces to `-`. */
function slug(heading: string): string {
  return heading
    .toLowerCase()
    .replace(/[^a-z0-9_\- ]/g, "")
    .replace(/ /g, "-");
}

/** Every heading outside code fences: its level, its text and its line. */
function headings(markdown: string) {
  const found: { level: number; text: string }[] = [];
  for (const m of prose(markdown).matchAll(/^(#{1,6}) +(.+?) *#*$/gm)) {
    found.push({ level: (m[1] as string).length, text: m[2] as string });
  }
  return found;
}

/** The slugs a link may target: every heading but the page's `# title`. */
function targets(markdown: string): Set<string> {
  const slugs = new Set<string>();
  const seen = new Map<string, number>();
  headings(markdown).forEach((h, i) => {
    const base = slug(h.text);
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    if (i === 0 && h.level === 1) return;
    slugs.add(n === 0 ? base : `${base}-${n}`);
  });
  return slugs;
}

/** Resolve `target` against the directory of `from` (both `../../`-rooted glob keys). */
function resolveLink(from: string, target: string): string {
  const parts = from.split("/").slice(0, -1);
  for (const part of target.split("/")) {
    if (part === "..") parts.pop();
    else if (part !== ".") parts.push(part);
  }
  return parts.join("/");
}

/** The lines after `**Parameters:**` or `**Fields:**` that are its bullets, nested ones included. */
function parameterBullets(markdown: string): string[] {
  const bullets: string[] = [];
  const lines = prose(markdown).split("\n");
  lines.forEach((line, i) => {
    if (!/^\*\*(?:Parameters|Fields):\*\*/.test(line)) return;
    for (const next of lines.slice(i + 1)) {
      if (/^\s*- /.test(next)) bullets.push(next.trim());
      else if (next.trim() !== "") break;
    }
  });
  return bullets;
}

/** The forms the site accepts for one parameter bullet. */
const BULLET =
  /^- `[A-Za-z_$][\w$.]*` \((.+?)\)(?:, (?:required|optional|default `[^`]+`|required inside the object|required by the signature))?(?:\.(?: .*)?|:)$/;

/** The deepest parenthesis nesting in `text`, the bullet's own `(type)` counting as one. */
function depth(text: string): number {
  let d = 0;
  let max = 0;
  for (const c of text) {
    if (c === "(") max = Math.max(max, ++d);
    if (c === ")") d--;
  }
  return max;
}

/** The `(type)` of a parameter bullet: from the first ` (` to its matching `)`. */
function typePart(bullet: string): string {
  const start = bullet.indexOf(" (");
  let d = 0;
  for (let i = start + 1; i < bullet.length; i++) {
    if (bullet[i] === "(") d++;
    if (bullet[i] === ")" && --d === 0) return bullet.slice(start + 1, i + 1);
  }
  return bullet.slice(start + 1);
}

describe("docs site gates", () => {
  test("every page starts with its # title", () => {
    const untitled = docsPages
      .filter(([, text]) => !text.startsWith("# "))
      .map(([path]) => repoPath(path));
    expect(untitled).toEqual([]);
  });

  test("every page's first paragraph is prose", () => {
    const bad: string[] = [];
    for (const [path, text] of docsPages) {
      const lines = text.split("\n").slice(1);
      const first = lines.find((l) => l.trim() !== "") ?? "";
      if (/^(\s*[-*+] |\s*\d+\. |\||```|#|<|>)/.test(first)) {
        bad.push(`${repoPath(path)}: ${first.slice(0, 40)}`);
      }
    }
    expect(bad).toEqual([]);
  });

  test("an entry heading is a single code span, and no two headings on a page share a slug", () => {
    const bad: string[] = [];
    for (const [path, text] of docsPages) {
      const seen = new Set<string>();
      for (const h of headings(text)) {
        if (h.text.includes("`") && !/^`[^`]+`$/.test(h.text)) {
          bad.push(`${repoPath(path)}: heading "${h.text}"`);
        }
        const s = slug(h.text);
        if (seen.has(s)) bad.push(`${repoPath(path)}: slug "${s}" repeats`);
        seen.add(s);
      }
    }
    expect(bad).toEqual([]);
  });

  test("every parameter bullet names one field in an accepted form", () => {
    let checked = 0;
    const bad: string[] = [];
    for (const [path, text] of docsPages) {
      for (const bullet of parameterBullets(text)) {
        checked++;
        if (!BULLET.test(bullet)) {
          bad.push(`${repoPath(path)}: ${bullet.slice(0, 80)}`);
        } else if (depth(typePart(bullet)) > 2) {
          bad.push(`${repoPath(path)}: nested type in ${bullet.slice(0, 80)}`);
        }
      }
    }
    expect(checked).toBeGreaterThan(0);
    expect(bad).toEqual([]);
  });

  test("every relative link names an existing page, and an anchor an entry, never a title", () => {
    let checked = 0;
    const broken: string[] = [];
    const slugsByPage = new Map(
      Object.entries(pages).map(([path, text]) => [path, targets(text)]),
    );
    for (const [path, text] of Object.entries(pages)) {
      const linkText = prose(text).replace(/`[^`\n]*`/g, "``");
      for (const m of linkText.matchAll(/\]\(([^)\s]*)\)/g)) {
        const href = m[1] as string;
        if (/^[a-z]+:/.test(href)) continue;
        const [target = "", anchor] = href.split("#");
        if (target !== "" && !target.endsWith(".md")) continue;
        checked++;
        const page = target === "" ? path : resolveLink(path, target);
        const slugs = slugsByPage.get(page);
        if (slugs === undefined) {
          broken.push(`${repoPath(path)}: no page ${target}`);
        } else if (anchor !== undefined && !slugs.has(anchor)) {
          broken.push(`${repoPath(path)}: no entry #${anchor} in ${href}`);
        }
      }
    }
    expect(checked).toBeGreaterThan(0);
    expect(broken).toEqual([]);
  });

  test("docs/README.md lists every page once, top-level pages before the sections after Get started", () => {
    const index = pages["../../docs/README.md"] as string;
    const listed = [...prose(index).matchAll(/\]\(([\w./-]+\.md)\)/g)].map(
      (m) => m[1] as string,
    );
    const all = docsPages
      .map(([path]) => repoPath(path).slice("docs/".length))
      .filter((p) => p !== "README.md" && !p.startsWith("brand/"));
    expect([...listed].sort()).toEqual([...all].sort());
    expect(new Set(listed).size).toBe(listed.length);
    const firstSection = listed.findIndex(
      (p) => p.includes("/") && !p.startsWith("get-started/"),
    );
    const lastTopLevel = listed.reduce(
      (last, p, i) => (p.includes("/") ? last : i),
      -1,
    );
    expect(firstSection).toBeGreaterThan(lastTopLevel);
  });

  test("CHANGELOG.md starts with # Changelog", () => {
    expect(changelog?.startsWith("# Changelog\n")).toBe(true);
  });
});

/**
 * AWS KMS is called supported only after its live test (spec, Constraints).
 * It passed on 2026-12-24, so every page that states the status says so,
 * links Verified live, and names what wasn't proven live; no page still
 * calls the keyring experimental or untested against real KMS.
 */
const KMS_STATUS = "supported, live-tested against aws kms on 2026-12-24";

/** What the live test didn't prove, named wherever the status is stated. */
const NOT_PROVEN = [
  "across aws accounts",
  "across regions or accounts",
  "throttling",
  "multi-region keys",
  "per-tenant keys",
];

describe("the AWS KMS keyring's status", () => {
  test("the README, AWS KMS, Verified live and the changelog state it, with its caveats and a link to Verified live", () => {
    const texts = {
      "README.md": [pages["../../README.md"], "docs/verified-live.md"],
      "docs/aws-kms.md": [pages["../../docs/aws-kms.md"], "(verified-live.md)"],
      "docs/verified-live.md": [
        pages["../../docs/verified-live.md"],
        "(#not-proven-live)",
      ],
      "CHANGELOG.md": [changelog, "(docs/verified-live.md)"],
    } as const;
    const bad: string[] = [];
    for (const [name, [text, link]] of Object.entries(texts)) {
      const plain = prose(text ?? "").replace(/\*\*/g, "");
      const lower = plain.toLowerCase();
      const at = lower.indexOf(KMS_STATUS);
      if (at < 0) {
        bad.push(`${name}: no status`);
        continue;
      }
      // The caveats and the link belong to the status: the paragraph it is in.
      const start = lower.lastIndexOf("\n\n", at) + 1;
      const end = lower.indexOf("\n\n", at);
      const paragraph = lower.slice(start, end < 0 ? undefined : end);
      if (!paragraph.includes(link)) bad.push(`${name}: no link ${link}`);
      for (const caveat of NOT_PROVEN) {
        if (!paragraph.includes(caveat)) bad.push(`${name}: no "${caveat}"`);
      }
    }
    expect(bad).toEqual([]);
  });

  test("Verified live's Not proven live section names every caveat", () => {
    const page = prose(pages["../../docs/verified-live.md"] ?? "");
    const start = page.search(/^## Not proven live$/m);
    expect(start).toBeGreaterThanOrEqual(0);
    const rest = page.slice(start + "## Not proven live".length);
    const next = rest.search(/^#{1,2} /m);
    const section = (next < 0 ? rest : rest.slice(0, next)).toLowerCase();
    const missing = NOT_PROVEN.filter((caveat) => !section.includes(caveat));
    expect(missing).toEqual([]);
    // Named here only, not wherever the status is stated.
    expect(section).toContain("refused by a context condition");
  });

  test("Verified live records the live run: its date, its commit and what it didn't prove", () => {
    const page = pages["../../docs/verified-live.md"] ?? "";
    expect(page).not.toMatch(/has not run yet/);
    expect(page).toMatch(/2026-12-24/);
    expect(page).toMatch(/`9e92323`/);
    expect(page).toMatch(/^## Not proven live$/m);
  });

  test("no sentence calls the AWS KMS keyring experimental or untested against real KMS", () => {
    const stale = [
      /\b(aws kms|kms keyrings?|kms)\b[^.]*\bexperimental\b/i,
      /until its live test has (passed|run)/i,
      /has not yet (called|reached) real (aws )?kms/i,
      /no call has yet reached real/i,
      /\blive test\b[^.]*\b(will prove|has not run)\b/i,
    ];
    const found: string[] = [];
    for (const [path, text] of [
      ...Object.entries(pages),
      ["../../CHANGELOG.md", changelog ?? ""] as const,
    ]) {
      for (const sentence of prose(text).split(/(?<=\.)\s+/)) {
        if (stale.some((r) => r.test(sentence))) {
          found.push(`${repoPath(path)}: ${sentence}`);
        }
      }
    }
    expect(found).toEqual([]);
  });
});
