# Events

The component records an event for every change and every release: who it was about (tenant, group, secret name, keyring), what happened and when. Never a value or a key. This page lists the events, says what they are and are not, and shows paging and pruning.

## What is recorded

| Kind            | When                                          | Fields                          |
| --------------- | --------------------------------------------- | ------------------------------- |
| `put`           | a value is stored                             | tenant, group, name, keyring    |
| `delete`        | a secret is deleted                           | tenant, group, name, keyring    |
| `group_created` | a group is created                            | tenant, group, keyring          |
| `group_deleted` | a group is deleted                            | tenant, group, keyring          |
| `kek_rotated`   | a group's DEK is re-wrapped by a KEK rotation | tenant, group, keyring          |
| `dek_rotated`   | a group gets a new DEK (`rotateGroup`)        | tenant, group, keyring          |
| `group_moved`   | a group moves to another keyring              | tenant, group, the new keyring  |
| `key_released`  | a group's DEK is released                     | tenant, group, keyring, purpose |
| `check`         | a keyring is checked                          | keyring                         |

Each event also has `at`, the time in epoch milliseconds.

## What events are not

- **Not a record of reads.** A query can't write, so a `get` from a query leaves no event, and a `get` from an action leaves none either. For a KMS keyring, each read is a `Decrypt` in CloudTrail, with the group's encryption context.
- **Not tamper-evident proof.** Events are rows in the component's table: anyone who can change your deployment's code or data can change them. They are a forensic trail for people already trusted to run the deployment, useful to answer "when was this key last changed, and was it released?", not evidence against those people.

## Paging

`events` returns a page, newest first: everyone's, a tenant's, or a group's. Pass a page's `cursor` back for the next, with the same filter:

```ts
/** One page of a user's history, newest first: pass `cursor` back for the next. */
export const userHistory = internalQuery({
  args: { userId: v.string(), cursor: v.optional(v.string()) },
  handler: async (ctx, { userId, cursor }): Promise<EventsPage> => {
    return await secretsFor().events(ctx, {
      group: `user:${userId}`,
      limit: 50,
      ...(cursor === undefined ? {} : { cursor }),
    });
  },
});
```

A group given without a tenant is the single-tenant group of that name. `limit` is 1 to 200, default 50. Events are your operators' view: expose a user's own events to that user only through your own function, scoped by `ctx.auth`.

## Keeping and pruning

Events are kept until your app deletes them: nothing prunes on its own. `pruneEvents` deletes events older than a time, oldest first, 500 a call, and says whether more remain. Run it daily from a cron, rescheduling itself while there is more:

```ts
/**
 * Deletes events older than 90 days, 500 a call, scheduling itself again
 * while more remain. `crons.ts` runs it daily.
 */
export const pruneEvents = internalMutation({
  args: {},
  returns: v.null(),
  handler: async (ctx): Promise<null> => {
    const before = Date.now() - KEEP_EVENTS_MS;
    const { more } = await secretsFor().pruneEvents(ctx, { before });
    if (more) {
      await ctx.scheduler.runAfter(0, internal.readmeExamples.pruneEvents, {});
    }
    return null;
  },
});
```

```ts
// Events are kept 90 days; `pruneEvents` deletes older ones, 500 a call.
crons.daily(
  "prune secrets events",
  { hourUTC: 3, minuteUTC: 30 },
  internal.readmeExamples.pruneEvents,
);
```

Choose the period your users and your regulator expect. Pruning removes the record of changes, never a secret.
