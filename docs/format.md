# Stored format, version 1

This page gives the exact bytes the component stores for a secret's value and for a group's wrapped data key, so code outside Convex can read them and so they stay readable across releases. `@sayedhfatimi/convex-secrets/envelope` implements it. A change to any byte on this page needs a new format version byte; readers refuse a version they don't know.

## Values

A value is encrypted with AES-256-GCM under its group's data key (DEK), a 32-byte key. Every encryption uses a fresh random 96-bit nonce, and the tag is 128 bits. The stored ciphertext is standard base64, padded, of:

```
0x01 ‖ nonce (12 bytes) ‖ ciphertext (as long as the UTF-8 value) ‖ tag (16 bytes)
```

The first byte is the format version. The plaintext is the value's UTF-8 bytes.

## Associated data

Each encryption binds its ciphertext to where it belongs through GCM's associated data, so a ciphertext copied to another row fails to decrypt instead of opening as the wrong secret. The associated data is the bytes `"cs"` (`0x63 0x73`) and the format version `0x01`, then, for each part in order, its UTF-8 length as a 4-byte big-endian integer followed by its UTF-8 bytes. The lengths make the encoding unambiguous.

| What                        | Parts                                                                                    |
| --------------------------- | ---------------------------------------------------------------------------------------- |
| A value                     | `"value"`, the tenant or `""` for none, the group, the secret's name                     |
| A DEK wrapped by an env KEK | `"dek"`, the tenant or `""` for none, the group, the keyring, the KEK version in decimal |

A tenant is never the empty string, so `""` stands only for a group with no tenant.

A value moved to another name, group or tenant, or a wrapped DEK moved to another group, tenant, keyring or KEK version, fails with the `integrity` error. So does a changed byte, a truncated ciphertext or another version byte.

## Wrapped data keys

**Env keyrings.** The DEK is encrypted with AES-256-GCM under the keyring's KEK version, a 32-byte key from `SECRETS_KEKS`, in the same layout as a value: standard base64 of `0x01 ‖ nonce (12 bytes) ‖ encrypted DEK (32 bytes) ‖ tag (16 bytes)`, with the associated data above. The group stores the KEK version beside it.

**AWS KMS keyrings.** The wrapped DEK is the ciphertext blob KMS returns from `GenerateDataKey`, `Encrypt` or, after a KEK rotation within one region and account, `ReEncrypt`, stored as base64, and the group stores the key ARN that KMS answered with. Unwrapping calls `Decrypt` with `KeyId` pinned to that ARN. Every call carries this encryption context:

<!-- sample: condensed -->
```ts
{
  ...decl.context, // the keyring's fixed entries
  "cs:keyring": keyring,
  "cs:group": group,
  ...(tenant ? { "cs:tenant": tenant } : {}),
}
```

The `cs:` keys are the component's own; a keyring's fixed `context` keys may not start with `cs:` in any letter case, and no two may differ only by case, since IAM matches context key names case-insensitively. The `cs:` entries come last, and a fixed key starting with `cs:` is dropped, so a fixed entry can never replace or add one. The context holds identifiers only, never a value, because KMS writes it in plain text to CloudTrail. An IAM policy can condition on it, for example with `kms:EncryptionContext:cs:group`.

## Released keys

`releaseKey` returns a group's DEK as `{ dek, dekVersion, formatVersion }`, where `dek` is the 32-byte DEK in standard base64. `sealed` returns the group's ciphertexts with its `dekVersion` and `formatVersion`. `openSealed(released, sealed)` opens every value, and refuses with `integrity` when the two DEK versions differ (the group's DEK was rotated since the key was released) or either format version is not 1.

## Test vectors

These fixed inputs give exactly these bytes. Hex is lower case. The nonce is fixed here only to pin the bytes: real encryptions draw a fresh random nonce.

Inputs:

- DEK: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- KEK: `808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f`
- Nonce: `c0c1c2c3c4c5c6c7c8c9cacb`

**Value 1:** tenant `t1`, group `user:abc`, name `bybit-key`, value `correct horse battery staple`.

- Associated data: `6373010000000576616c756500000002743100000008757365723a6162630000000962796269742d6b6579`
- Stored ciphertext: `AcDBwsPExcbHyMnKy2MnVRUSG+J+8LaP0VeMijc4B4ZNRcJszkuzJ2+RtcXwWXJWXX5vqg2eKBCV`

**Value 2:** no tenant, group `instance`, name `resend-api-key`, value `pässwörd ✓`.

- Associated data: `6373010000000576616c75650000000000000008696e7374616e63650000000e726573656e642d6170692d6b6579`
- Stored ciphertext: `AcDBwsPExcbHyMnKy3CLgxQED1Xo6r3dQK4/bnrvSdeKcdtMeBgL7Hzrkg==`

**Wrapped DEK:** the DEK above, wrapped by the KEK above as version 3 of keyring `users`, for tenant `t1` and group `user:abc`.

- Associated data: `6373010000000364656b00000002743100000008757365723a6162630000000575736572730000000133`
- Stored wrapped DEK: `AcDBwsPExcbHyMnKy2Q9goG4qOXECiY9RE6sPj850BhS9hXkQjH3tqYzynOcpc8DuzS+fvCwSmWkVU27/w==`

The package's tests check these vectors on every run.
