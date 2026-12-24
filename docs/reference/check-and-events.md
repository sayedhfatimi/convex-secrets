# Check and events

The readiness check, which runs a round trip through each keyring and says what failed, and the event record, which your app pages through and prunes.

## `check`

```ts
check(ctx: ActionCtx, args?: { keyring?: KeyringName }): Promise<CheckReport>;
```

A readiness round trip for each declared keyring, or the one named. Nothing is stored but one `check` event a keyring. It needs an action `ctx`.

**Parameters:**

- `ctx` (`ActionCtx`), required.
- `args` (`{ keyring?: KeyringName }`), default `{}`:
  - `keyring` (`string`), optional. Check only this keyring.

**Returns:** `Promise<CheckReport>`: one report per keyring, with `ok`, the `steps` in order (each `{ step, ok, detail? }`), and per kind:

- env: `versions`, the KEK versions present in `SECRETS_KEKS`, and `groupsNeedingMissingVersions`, the groups whose version is missing;
- KMS: `latencyMs`, the round trip's time, `causes`, the ranked likely fixes when AWS refused, and `groupsNeedingMissingVersions` when the key itself was found unavailable.

**Errors:**

- `invalid_argument`: `keyring` names a keyring that isn't declared.

**Behaviour:**

- One keyring's failure, thrown or reported, never stops the others: it is that keyring's report, with `ok: false` and a failed step whose `detail` is the error's code and message (scrubbed of credentials).
- Env steps: `keks present`, `versions`, `round trip` (a new DEK wrapped under the highest version, unwrapped, a probe sealed and opened), then `groups`.
- KMS steps: `credentials`, `describe key` (refused counts as passed, noted: DescribeKey is optional), `generate data key`, `decrypt (pinned)`, `seal and open`, and `groups` when the key was found unavailable. It stops at the first failed step. Per-tenant keys from the credentials callback are not probed.
- AWS refuses an alias ARN in the IAM policy, a context condition that doesn't match, a missing allow and a key policy without the IAM statement with the same error, so `causes` ranks them, most likely first, and never names one.

**Example:**

```ts
/**
 * Whether each keyring is ready: for `app` the KEK versions present, for
 * `users` the AWS key, the KMS key and a round trip. Run it from the
 * dashboard or `npx convex run usage:checkKeyrings` after changing keys.
 */
export const checkKeyrings = internalAction({
  args: {},
  handler: async (ctx): Promise<CheckReport> => {
    return await secretsFor().check(ctx);
  },
});
```

**See also:** [Check](../check.md).

## `events`

```ts
events(ctx: QueryCtx | MutationCtx | ActionCtx, args?: { cursor?: string; limit?: number; tenant?: Tenant; group?: GroupName }): Promise<EventsPage>;
```

Events, newest first, a page at a time: everyone's, a tenant's, or a group's. Any `ctx`; from a query it is reactive.

**Parameters:**

- `ctx` (`QueryCtx | MutationCtx | ActionCtx`), required.
- `args` (`{ cursor?: string; limit?: number; tenant?: Tenant; group?: GroupName }`), default `{}`:
  - `cursor` (`string`), optional. The `cursor` of the page before, for the next one. Pass it back only with the same `tenant` and `group` that produced it.
  - `limit` (`number`), default `50`. Events a page, 1 to 200.
  - `tenant` (`string`), optional. Only this tenant's events.
  - `group` (`string`), optional. Only this group's events: with `tenant`, that tenant's group; without, the single-tenant group of that name.

**Returns:** `Promise<EventsPage>`: `{ page, cursor, isDone }` ([`EventsPage`](types.md#eventspage)).

**Errors:**

- `invalid_argument`: a `limit` outside 1 to 200, or a bad tenant or group name.

**Example:**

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

**See also:** [Events](../events.md).

## `pruneEvents`

```ts
pruneEvents(ctx: MutationCtx | ActionCtx, args: { before: number }): Promise<{ deleted: number; more: boolean }>;
```

Deletes events older than `before`, oldest first, at most 500 a call. Nothing prunes on its own: call it on your own schedule.

**Parameters:**

- `ctx` (`MutationCtx | ActionCtx`), required.
- `args` (`{ before: number }`), required:
  - `before` (`number`), required. A time in epoch milliseconds: events older than it go.

**Returns:** `Promise<{ deleted: number; more: boolean }>`: how many it deleted, and whether older events remain.

**Errors:**

- `invalid_argument`: `before` is not a number.

**Example:**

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

**See also:** [Events](../events.md#keeping-and-pruning).
