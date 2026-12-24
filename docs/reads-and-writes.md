# Reads and writes

Which of your functions can read or write which secrets is decided by two facts of Convex's runtime, not by choice: queries and mutations can't make network calls, and their randomness is a stream seeded per call. This page gives the table, then the reasons, then what happens when a call is made from the wrong place.

## What each function can do

| Operation                                           | Query | Mutation                      | Action |
| --------------------------------------------------- | ----- | ----------------------------- | ------ |
| `get`, `getOrThrow`: env keyring                    | yes   | yes                           | yes    |
| `get`, `getOrThrow`: KMS keyring                    | no    | no                            | yes    |
| `put`: env keyring                                  | no    | yes, into a group that exists | yes    |
| `put`: KMS keyring                                  | no    | no                            | yes    |
| `put` that creates the group                        | no    | no                            | yes    |
| `createGroup`, `rotateGroup`                        | no    | no                            | yes    |
| `releaseKey`, `moveGroup`, `check`                  | no    | no                            | yes    |
| `list`, `sealed`, `job`, `events`                   | yes   | yes                           | yes    |
| `delete`, `deleteGroup`, `rotateKek`, `pruneEvents` | no    | yes                           | yes    |

The types catch what they can: a method that always needs an action takes only an action's `ctx`. `get`, `getOrThrow` and `put` can't know a group's keyring from their types, so a wrong call fails at the call with `wrong_context`.

## Why KMS needs an action

A KMS keyring's key never leaves AWS: every wrap and unwrap is a call to KMS over HTTPS, and only actions can make network calls. So everything that needs a KMS keyring's data key runs in an action, and a query or mutation asking for one fails with `wrong_context`, naming the group and keyring. **It never falls back to anything else**: no env key stands in for a KMS key, and nothing is attempted.

`list`, `sealed`, `delete` and `deleteGroup` need no key, so they work on any keyring from anywhere they are allowed.

## Why a data key is made only in an action

In a query or a mutation, `crypto.getRandomValues` is a stream seeded once per call from the backend's secure generator, and the seed is recorded with the call's outcome, so the call can be replayed deterministically. That is fine for a nonce, which must be unique but needn't be secret beyond the call. It is not fine for a key: anyone who can read the recorded seed can reproduce every byte the call drew. The runtime itself refuses key generation there (`crypto.subtle.generateKey` fails).

So **a DEK is made only in an action**, where randomness comes from the system's generator: by `crypto.subtle.generateKey` for an env keyring, or by KMS `GenerateDataKey`. That is why creating a group (`createGroup`, or the first `put` with `keyring`) and rotating a group's DEK are actions, and why a mutation can `put` only into a group that already exists.

A mutation's `put` into an env keyring's group draws its 96-bit nonce from that seeded stream. Each call has its own seed, so nonces stay unique; the nonce is not secret, and the key it is used with was made in an action ([Security](security.md#randomness)).

## Choosing where to read

- Read a secret in the function that uses it, and use it there: send the API key upstream from the action that read it, check the signature in the query that read the secret. Never return a value to a client.
- A query that reads an env keyring's secret is reactive like any query, and its result is cached by its arguments: return what the secret was used for (`true`, a signed URL), never the secret.
- A KMS keyring's value is read only in actions, which are not reactive or cached; each read is one KMS call.

```ts
/**
 * Uses the user's key for `service` on the server: the value is read here,
 * sent to that service's URL, and only whether the call worked comes back.
 * A KMS keyring's value can be read only in an action.
 */
export const useApiKey = action({
  args: { service: vService },
  returns: v.object({ ok: v.boolean() }),
  handler: async (ctx, { service }): Promise<{ ok: boolean }> => {
    const group = await myGroup(ctx);
    const apiKey = await secretsFor().getOrThrow(ctx, { group, name: service });
    const res = await fetch(SERVICES[service], {
      headers: { authorization: `Bearer ${apiKey}` },
    });
    return { ok: res.ok };
  },
});
```

## The wrong place

| Call                                                                    | Fails with                                                                |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `get` or `getOrThrow` of a KMS keyring's group from a query or mutation | `wrong_context`: call it from an action                                   |
| `put` into a KMS keyring's group from a mutation                        | `wrong_context`                                                           |
| `put` into a group that doesn't exist, from a mutation                  | `wrong_context`: call `createGroup`, or put from an action with a keyring |
| `put` into a group that doesn't exist, from an action without `keyring` | `not_found`: pass a keyring to create it                                  |
