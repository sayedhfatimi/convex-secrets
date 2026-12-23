import { generateDek, unwrapDek, wrapDek } from "../../crypto/envelope.js";
import {
  SecretsError,
  type SecretsErrorFields,
  wrappedDekIntegrityFailed,
} from "../../shared/errors.js";
import type { KekBinding } from "../../shared/types.js";
import type { KekProvider, ProviderContext, WrappedDek } from "../types.js";
import { parseKeks } from "./keks.js";

/**
 * The env KEK holder: keys from the component's `SECRETS_KEKS`. New wraps use
 * the keyring's highest version; an unwrap uses the version it was wrapped
 * with.
 */

/** The keyring's keys by version; never empty. */
function versionsOf(
  pc: ProviderContext,
  keyring: string,
  fields: SecretsErrorFields,
): Map<number, Uint8Array> {
  const versions = parseKeks(pc.keks?.()).get(keyring);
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

export const envProvider: KekProvider = {
  inTransaction: true,

  async generate(pc, b) {
    const dek = await generateDek();
    return { dek, ...(await wrap(pc, b, dek)) };
  },

  wrap,

  async unwrap(pc, b, w) {
    // Wrapped by another kind of holder: not ours to open.
    if (w.kek.kind !== "env") throw wrappedDekIntegrityFailed(b);
    const { version } = w.kek;
    const kek = parseKeks(pc.keks?.()).get(b.keyring)?.get(version);
    if (kek === undefined) {
      throw new SecretsError(
        "key_unavailable",
        `SECRETS_KEKS has no key "${b.keyring}" version ${version}`,
        fieldsOf(b),
      );
    }
    return unwrapDek(kek, b, version, w.wrappedDek);
  },

  /** The keys present; the component adds what only it can count. */
  async check(pc) {
    const report = { keyring: pc.keyring, kind: "env" as const };
    try {
      const versions = versionsOf(pc, pc.keyring, { keyring: pc.keyring });
      return {
        ...report,
        ok: true,
        versions: [...versions.keys()].sort((x, y) => x - y),
        steps: [{ step: "keks present", ok: true }],
      };
    } catch (e) {
      if (!(e instanceof SecretsError)) throw e;
      return {
        ...report,
        ok: false,
        versions: [],
        steps: [{ step: "keks present", ok: false, detail: e.message }],
      };
    }
  },
};
