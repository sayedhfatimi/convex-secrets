import { toBase64 } from "../crypto/bytes.js";
import { openValue, sealValue } from "../crypto/envelope.js";
import { SecretsError } from "../shared/errors.js";
import { scrub } from "../shared/scrub.js";
import type { CheckStep, SecretRef } from "../shared/types.js";
import { CHECK_GROUP } from "./types.js";

/**
 * What the providers' readiness checks share: the steps as they run, a
 * failure's detail (its code and message, scrubbed), and the probe value
 * sealed and opened under a DEK.
 */

/** The probe's place: a secret of the check group (nothing is stored there). */
const PROBE_REF: SecretRef = { group: CHECK_GROUP, name: "probe" };

/**
 * A failure as a step's detail: `<code>: <message>` for a `SecretsError`
 * (identifiers only, and a provider's text already scrubbed of the
 * credentials), anything else unechoed. `secrets` are scrubbed again here.
 */
export function detailOf(e: unknown, secrets: string[]): string {
  const text =
    e instanceof SecretsError ? `${e.code}: ${e.message}` : "unexpected error";
  return scrub(text, secrets);
}

/** The steps of one check, and the secrets no detail may carry. */
export class CheckSteps {
  readonly steps: CheckStep[] = [];
  readonly secrets: string[] = [];

  /** Adds `s` (and its base64) to what details are scrubbed of. */
  hide(s: string | Uint8Array | undefined): void {
    if (s === undefined) return;
    this.secrets.push(typeof s === "string" ? s : toBase64(s));
  }

  pass(step: string, detail?: string): void {
    this.steps.push({
      step,
      ok: true,
      ...(detail === undefined ? {} : { detail: scrub(detail, this.secrets) }),
    });
  }

  /** A failed step: the error as its detail (`detailOf`). */
  fail(step: string, e: unknown): void {
    this.steps.push({ step, ok: false, detail: detailOf(e, this.secrets) });
  }

  get ok(): boolean {
    return this.steps.every((s) => s.ok);
  }
}

/**
 * Seals a random probe value under `dek` for the check group and opens it
 * again: `integrity` unless it comes back equal. The probe is random, and
 * `steps` hides it, so no detail can carry it.
 */
export async function sealAndOpen(
  dek: Uint8Array,
  keyring: string,
  steps: CheckSteps,
): Promise<void> {
  const probe = toBase64(crypto.getRandomValues(new Uint8Array(24)));
  steps.hide(probe);
  const sealed = await sealValue(dek, PROBE_REF, probe);
  const opened = await openValue(dek, PROBE_REF, sealed);
  if (opened !== probe) {
    throw new SecretsError(
      "integrity",
      `the probe sealed for keyring "${keyring}" opened to another value`,
      { keyring },
    );
  }
}
