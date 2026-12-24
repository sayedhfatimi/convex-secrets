# Rotation

Keys can be changed without downtime and without touching a value's plaintext outside the component. There are three operations: rotating a keyring's key-encryption key (KEK) re-wraps every group's data key (DEK), rotating a group's DEK re-encrypts that group's values, and moving a group re-wraps its DEK under another keyring.

| Operation     | Changes                                      | Values re-encrypted | A released key | Runs as                      |
| ------------- | -------------------------------------------- | ------------------- | -------------- | ---------------------------- |
| `rotateKek`   | every group's wrapped DEK, under the new KEK | no                  | still valid    | a paged job on the scheduler |
| `rotateGroup` | one group's DEK                              | yes                 | invalidated    | one action                   |
| `moveGroup`   | one group's keyring                          | no                  | still valid    | one action                   |

## Rotating a keyring's KEK

Make the new key current first, then run `rotateKek` for the keyring:

- **Env keyring:** add a new version to `SECRETS_KEKS`, keeping the old one ([Env keys](env-keys.md#adding-a-version-and-rotating)). New wraps use the highest version.
- **KMS keyring:** change the keyring's `keyId` to the new key's ARN (the example reads it from `EXAMPLE_KMS_KEY_ID` on each call, so this is `npx convex env set`, no redeploy). New groups go under the new key at once; existing groups keep reading under the ARN stored with them.

```ts
/**
 * Re-wraps every `app` group under the keyring's highest KEK version, after
 * a new version was added to `SECRETS_KEKS`. Returns the job's id; the job
 * runs on the scheduler, 100 groups a page. Running it again resumes an
 * unfinished job.
 */
export const rotateAppKek = internalMutation({
  args: {},
  returns: v.object({ jobId: v.string() }),
  handler: async (ctx) => {
    return await secretsFor().rotateKek(ctx, { keyring: "app" });
  },
});
```

`rotateKek` returns a job id at once. The job re-wraps the keyring's groups 100 a page, one page at a time, each DEK unchanged:

- **KMS, both keys in one region and account:** `ReEncrypt`, so the DEK never leaves KMS. One principal needs `kms:ReEncryptFrom` on the old key and `kms:ReEncryptTo` on the new.
- **KMS across regions or accounts, and env keyrings:** unwrapped under the old key, wrapped under the new.
- **A group it can't reach** (its env version missing, its KMS key disabled or gone, access refused) is listed in the job's `unavailable` with the reason, counted in `unavailableCount`, and the job goes on: never skipped silently. The first 50 are listed.
- **A page that fails as a whole** (KMS unavailable, a config error) writes the job's `error` and stops, unfinished. Call `rotateKek` again: a keyring has at most one unfinished job, and the call resumes it under the call's config, starting over from the first page. Groups already on the target are skipped (a check, no re-wrap), and the job's counts start again, so a target changed since the job stopped (a version added meanwhile, say) reaches every group, and a group still unreachable is listed once. A page still running from before the resume stops at its next write.
- **A job that shows no progress**, unfinished with no `error` and `done` not moving, had a page die without writing one (an action that timed out, say). It is resumed the same way: call `rotateKek` again.

Resume a job only after it wrote an `error` or stopped making progress. A `rotateKek` on a job still running restarts it from the first page, so a cron calling it on a schedule rescans the keyring each time. Read `job` before resuming: a resume resets `done`, `unavailable` and `unavailableCount`, and a group listed only there shows again only if the new pass still can't reach it.

Watch it with `job`, reactively from a query:

```ts
/** A rotation job's progress: groups done, groups it could not reach, finished. */
export const rotation = internalQuery({
  args: { jobId: v.string() },
  handler: async (ctx, { jobId }): Promise<JobStatus | null> => {
    return await secretsFor().job(ctx, { jobId });
  },
});
```

A finished job doesn't revisit the groups it listed as unavailable. Fix what made them unavailable (restore the version, re-enable the key, fix the policy), then, once the job is `finished`, call `rotateKek` again: the new job skips every group already on the target and retries the rest.

A `rotateGroup`, a `moveGroup` or a group's creation (a `put` with `keyring`, or `createGroup`) is refused with `invalid_argument`, changing nothing, when it could put a group under the old key: one still running when a job of its keyring (for a move, the keyring `to`) starts or resumes, and one that starts later under a config naming a KMS key the deployment had seen before the job replaced it (a deploy not yet updated). Call it again: under the current config it uses the new key ([`rotateGroup`](reference/rotation.md#rotategroup)). A `rotateKek` under such a config is refused the same way, rather than move every group back. This has limits: a tenant's own key from the credentials callback isn't in the config, so only the first refusal covers it.

**A key a rotation replaced can't be returned to on that keyring.** After a job moves a keyring from key A to key B, a config declaring A again is the stale case above, at any later time: its `rotateKek`, `createGroup`, a `put` that creates its group, `rotateGroup` and a `moveGroup` to that keyring are all refused. An alias is no way round it, since `keyId` must be a key ARN. To leave B, rotate to a new key, or declare a new keyring under the key you want and `moveGroup` each group to it.

When a job is `finished` with `unavailableCount: 0`, run `rotateKek` once more before retiring the old key, as defence in depth. It moves what those refusals don't cover: a new group, rotation or move under an old key the deployment never recorded (an empty keyring's old key, say), which the refusals can't tell from a new one, or under a tenant's old key from the credentials callback by a call that started after the job. So start the second job only once no call started before the change can still be running: an action can run for up to 30 minutes, so wait at least that long after the change.

To confirm, once the second job is `finished`: page `events` back, newest first, to the job's `startedAt` (from `job`), and look for a `kek_rotated` event with this keyring. None means it re-wrapped nothing. The job's `done` is not the signal: it counts the groups already on the new key too.

When a job re-wraps nothing, every group is under the new key: an old env version can be removed from `SECRETS_KEKS`, and an old KMS key disabled, then (after a wait you choose) scheduled for deletion. A group still under a deleted key is lost.

For a KMS keyring, `check()` can't confirm this: it probes only the keyring's declared `keyId`, never the older ARNs groups may still be stored under, so it reports nothing missing while an old key is still enabled ([Check](check.md#reading-a-report)). The second job is what confirms it.

**A KEK rotation keeps each data key**, so a backup taken before it holds the data keys wrapped under the old key, and with the old key kept, that backup opens the current ciphertexts. To cut the old key off as well, run `rotateGroup` for each group after the job (new data keys, values re-encrypted; it invalidates released keys), then retire the old key ([Security](security.md#old-keys-and-backups)).

AWS's automatic yearly rotation of a KMS key needs none of this: KMS keeps the old key material under the same ARN.

## Rotating a group's DEK

`rotateGroup` makes a new DEK for one group (under the key its keyring's new wraps use), re-encrypts each of its secrets under it, and swaps them all in one mutation that bumps `dekVersion`. A group holds at most 100 secrets so that this fits one step.

```ts
/**
 * A new data key for the user's group, every value re-encrypted under it
 * (e.g. after a release the app no longer trusts). Internal: the app's own
 * code decides when.
 */
export const rotateUserKey = internalAction({
  args: { userId: v.string() },
  returns: v.object({ dekVersion: v.number() }),
  handler: async (ctx, { userId }): Promise<{ dekVersion: number }> => {
    return await secretsFor().rotateGroup(ctx, { group: groupOf(userId) });
  },
});
```

- It invalidates every key released before it: that is how to cut off a worker whose key leaked ([Releasing keys](releasing-keys.md#what-rotation-does-to-a-released-key)).
- A put or delete landing during the rotation makes it read the group again, at most 3 times, then fail with `invalid_argument`. A failed rotation changed nothing: call it again.
- A rotation overlapping a KEK rotation of the group's keyring (a `rotateKek` job started or resumed while it ran) fails with `invalid_argument` rather than put the group back under the old key, as does one under a config naming a KMS key the latest job replaced. Call it again.

## Moving a group to another keyring

`moveGroup` unwraps a group's DEK under its own keyring and wraps it under keyring `to` (the key `to`'s new wraps use for the group's tenant). The values and the DEK are unchanged, so a released key still opens them. Both keyrings must be declared.

```ts
/**
 * Moves an app-wide group from the `app` env keyring to the `users` KMS
 * keyring: its data key is unwrapped under `app` and wrapped by KMS. The
 * values, and any key released before, are unchanged.
 */
export const moveToKms = internalAction({
  args: { group: v.string() },
  returns: v.null(),
  handler: async (ctx, { group }): Promise<null> => {
    await secretsFor().moveGroup(ctx, { group, to: "users" });
    return null;
  },
});
```

A move keeps the data key too: to cut the old keyring's key off from backups taken before the move, run `rotateGroup` after it, then retire the old key ([Security](security.md#old-keys-and-backups)).

This is how to:

- move from an env keyring to a KMS keyring, or back ([From env keys to AWS KMS](guides/env-to-kms.md));
- move between KMS keys in different AWS accounts: each keyring keeps its own credentials callback, so the move needs no cross-account key policy;
- rename a keyring, since a name is permanent: declare the new one, move every group, then drop the old declaration.

The 0.1.0 live test moved a group between two keys in one account and a group from an env keyring to KMS; a move across accounts runs the same code with a second callback, and has not been tested across accounts ([Verified live](verified-live.md#step-4-kek-rotation-and-moves)).

Moving many groups is one call per group. A failed move changed nothing; call it again. That includes a move refused with `invalid_argument` because it overlapped a KEK rotation of `to`, or ran under a config naming a KMS key `to`'s latest job replaced: called again, it wraps under the current key.
