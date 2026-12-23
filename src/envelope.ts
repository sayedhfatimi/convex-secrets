/**
 * `@sayedhfatimi/convex-secrets/envelope`: opens a group's values outside
 * Convex, given the key `releaseKey` returned and the records `sealed`
 * returned. It imports nothing from `convex`, so a worker can use it with
 * only this package installed. The bytes are in `docs/format.md`.
 */

export {
  FORMAT_VERSION,
  openSealed,
  openValue,
  sealValue,
} from "./crypto/envelope.js";
export { type ErrorCode, SecretsError } from "./shared/errors.js";
export type { ReleasedKey, SealedGroup, SecretRef } from "./shared/types.js";
