import { constantTimeEqual } from "../../crypto/bytes.js";
import { generateDek, unwrapDek, wrapDek } from "../../crypto/envelope.js";
import {
  SecretsError,
  type SecretsErrorFields,
  wrappedDekIntegrityFailed,
} from "../../shared/errors.js";
import type { KekBinding } from "../../shared/types.js";
import { CheckSteps, sealAndOpen } from "../check.js";
import {
  CHECK_GROUP,
  type KekProvider,
  type ProviderContext,
  type WrappedDek,
} from "../types.js";
import { type Keks, parseKeks } from "./keks.js";

/**
 * The env KEK holder: keys from the component's `SECRETS_KEKS`. New wraps use
 * the keyring's highest version; an unwrap uses the version it was wrapped
 * with.
 */

/**
 * `parseKeks` for one call: its error also names `fields`, except that a
 * malformed entry's own keyring is kept.
 */
function keksFor(pc: ProviderContext, fields: SecretsErrorFields): Keks {
  try {
    return parseKeks(pc.keks?.());
  } catch (e) {
    if (!(e instanceof SecretsError)) throw e;
    throw new SecretsError(e.code, e.message, {
      ...fields,
      ...(e.keyring === undefined ? {} : { keyring: e.keyring }),
    });
  }
}

/** The keyring's keys by version; never empty. */
function versionsOf(
  pc: ProviderContext,
  keyring: string,
  fields: SecretsErrorFields,
): Map<number, Uint8Array> {
  const versions = keksFor(pc, fields).get(keyring);
  if (versions === undefined) {
    throw new SecretsError(
      "key_unavailable",
      `SECRETS_KEKS has no key for keyring "${keyring}"`,
      fields,
    );
  }
  return versions;
}

const fieldsOf = (b: KekBinding): SecretsErrorFields => ({
  keyring: b.keyring,
  group: b.group,
  ...(b.tenant === undefined ? {} : { tenant: b.tenant }),
});

async function wrap(
  pc: ProviderContext,
  b: KekBinding,
  dek: Uint8Array,
): Promise<WrappedDek> {
  const versions = versionsOf(pc, b.keyring, fieldsOf(b));
  const version = Math.max(...versions.keys());
  const kek = versions.get(version) as Uint8Array;
  return {
    wrappedDek: await wrapDek(kek, b, version, dek),
    kek: { kind: "env", version },
  };
}

async function unwrap(
  pc: ProviderContext,
  b: KekBinding,
  w: WrappedDek,
): Promise<Uint8Array> {
  // Wrapped by another kind of holder: not ours to open.
  if (w.kek.kind !== "env") throw wrappedDekIntegrityFailed(b);
  const { version } = w.kek;
  const kek = keksFor(pc, fieldsOf(b)).get(b.keyring)?.get(version);
  if (kek === undefined) {
    throw new SecretsError(
      "key_unavailable",
      `SECRETS_KEKS has no key "${b.keyring}" version ${version}`,
      fieldsOf(b),
    );
  }
  return unwrapDek(kek, b, version, w.wrappedDek);
}

export const envProvider: KekProvider = {
  inTransaction: true,

  async generate(pc, b) {
    const dek = await generateDek();
    return { dek, ...(await wrap(pc, b, dek)) };
  },

  wrap,
  unwrap,

  async rekey(pc, b, w) {
    const versions = versionsOf(pc, b.keyring, fieldsOf(b));
    const highest = Math.max(...versions.keys());
    if (w.kek.kind === "env" && w.kek.version === highest) return null;
    const dek = await unwrap(pc, b, w);
    try {
      return await wrap(pc, b, dek);
    } finally {
      dek.fill(0);
    }
  },

  /**
   * The keys present, their versions, and a round trip for the probe group:
   * a new DEK wrapped under the highest version, unwrapped, and a probe
   * sealed and opened under it; nothing stored. The component counts the
   * groups needing a missing version (`missing`).
   */
  async check(pc) {
    const steps = new CheckSteps();
    const report = { keyring: pc.keyring, kind: "env" as const };
    let versions: number[];
    try {
      const present = versionsOf(pc, pc.keyring, { keyring: pc.keyring });
      versions = [...present.keys()].sort((x, y) => x - y);
      steps.pass("keks present");
    } catch (e) {
      if (!(e instanceof SecretsError)) throw e;
      steps.fail("keks present", e);
      return { ...report, ok: false, versions: [], steps: steps.steps };
    }
    steps.pass("versions", versions.join(", "));
    const b: KekBinding = { group: CHECK_GROUP, keyring: pc.keyring };
    let dek: Uint8Array | undefined;
    try {
      dek = await generateDek();
      steps.hide(dek);
      const back = await unwrap(pc, b, await wrap(pc, b, dek));
      try {
        if (!constantTimeEqual(back, dek)) throw wrappedDekIntegrityFailed(b);
      } finally {
        back.fill(0);
      }
      await sealAndOpen(dek, pc.keyring, steps);
      steps.pass("round trip");
    } catch (e) {
      steps.fail("round trip", e);
    } finally {
      dek?.fill(0);
    }
    return { ...report, ok: steps.ok, versions, steps: steps.steps };
  },

  /**
   * A group needs a missing version when its own isn't among those present
   * (all of them, when none is); always counted, so a ready keyring
   * reports 0.
   */
  missing(report) {
    const present = new Set(report.versions ?? []);
    return (kek) => kek.kind !== "env" || !present.has(kek.version);
  },
};
