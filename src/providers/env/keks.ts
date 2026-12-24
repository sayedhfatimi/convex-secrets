import { fromBase64 } from "../../crypto/bytes.js";
import { SecretsError } from "../../shared/errors.js";
import { isKeyringName } from "../../shared/names.js";
import type { KeyringName } from "../../shared/types.js";

/** The env KEKs: per keyring, 32-byte keys by version. */
export type Keks = Map<KeyringName, Map<number, Uint8Array>>;

const KEY_BYTES = 32;
const VERSION = /^[1-9][0-9]*$/;

/**
 * `SECRETS_KEKS` parsed: comma-separated `<keyring>:<version>:<base64 of 32
 * bytes>` entries, whitespace around each allowed. Errors name an entry by
 * position (and keyring, when that part is a valid name), never by its text:
 * a mistyped entry can have key bytes anywhere in it. When an entry is
 * refused, the key bytes decoded so far are zeroed before the throw (best
 * effort: the env var's text itself is a string, and can't be).
 */
export function parseKeks(raw: string | undefined): Keks {
  if (raw === undefined || raw.trim() === "") {
    throw new SecretsError("key_unavailable", "SECRETS_KEKS is not set");
  }
  const keks: Keks = new Map();
  try {
    return parseEntries(raw, keks);
  } catch (e) {
    for (const versions of keks.values()) {
      for (const key of versions.values()) key.fill(0);
    }
    throw e;
  }
}

/** The entries of `raw`, added to `keks` as they are parsed; throws on the first refused. */
function parseEntries(raw: string, keks: Keks): Keks {
  for (const [i, entry] of raw.split(",").entries()) {
    const parts = entry.trim().split(":");
    const [first, versionText = "", keyText = ""] = parts;
    const keyring =
      parts.length > 1 && isKeyringName(first) ? first : undefined;
    const bad = (why: string): never => {
      const named = keyring === undefined ? "" : ` (keyring "${keyring}")`;
      throw new SecretsError(
        "invalid_argument",
        `SECRETS_KEKS entry ${i + 1}${named}: ${why}`,
        keyring === undefined ? {} : { keyring },
      );
    };
    if (parts.length !== 3) bad("expected <keyring>:<version>:<base64 key>");
    if (keyring === undefined) return bad("bad keyring name");
    const version = Number(versionText);
    if (!VERSION.test(versionText) || !Number.isSafeInteger(version)) {
      bad("the version must be a positive integer");
    }
    let key: Uint8Array | undefined;
    try {
      key = fromBase64(keyText);
    } catch {
      key = undefined;
    }
    if (key?.length !== KEY_BYTES) {
      key?.fill(0);
      return bad(`the key must be standard base64 of ${KEY_BYTES} bytes`);
    }
    const versions = keks.get(keyring) ?? new Map<number, Uint8Array>();
    if (versions.has(version)) {
      key.fill(0);
      bad(`version ${version} is given twice`);
    }
    keks.set(keyring, versions.set(version, key));
  }
  return keks;
}
