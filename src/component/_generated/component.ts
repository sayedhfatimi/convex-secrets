/* eslint-disable */
/**
 * Generated `ComponentApi` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type { FunctionReference } from "convex/server";

/**
 * A utility for referencing a Convex component's exposed API.
 *
 * Useful when expecting a parameter like `components.myComponent`.
 * Usage:
 * ```ts
 * async function myFunction(ctx: QueryCtx, component: ComponentApi) {
 *   return ctx.runQuery(component.someFile.someQuery, { ...args });
 * }
 * ```
 */
export type ComponentApi<Name extends string | undefined = string | undefined> =
  {
    check: {
      check: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          hash: string;
          keyring?: string;
        },
        Array<{
          causes?: Array<string>;
          groupsNeedingMissingVersions?: number;
          keyring: string;
          kind: "env" | "aws-kms";
          latencyMs?: number;
          ok: boolean;
          steps: Array<{ detail?: string; ok: boolean; step: string }>;
          versions?: Array<number>;
        }>,
        Name
      >;
    };
    events: {
      events: FunctionReference<
        "query",
        "internal",
        { cursor?: string; group?: string; limit?: number; tenant?: string },
        {
          cursor: string;
          isDone: boolean;
          page: Array<{
            at: number;
            group?: string;
            keyring?: string;
            kind:
              | "put"
              | "delete"
              | "group_created"
              | "group_deleted"
              | "kek_rotated"
              | "dek_rotated"
              | "group_moved"
              | "key_released"
              | "check";
            name?: string;
            purpose?: string;
            tenant?: string;
          }>;
        },
        Name
      >;
      pruneEvents: FunctionReference<
        "mutation",
        "internal",
        { before: number },
        { deleted: number; more: boolean },
        Name
      >;
    };
    groups: {
      create: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          group: string;
          hash: string;
          keyring: string;
          tenant?: string;
        },
        { created: boolean; dekVersion: number },
        Name
      >;
      delete: FunctionReference<
        "mutation",
        "internal",
        { group: string; tenant?: string },
        boolean,
        Name
      >;
    };
    queries: {
      ping: FunctionReference<"query", "internal", {}, string, Name>;
    };
    release: {
      releaseKey: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          group: string;
          hash: string;
          purpose: string;
          tenant?: string;
        },
        { dek: string; dekVersion: number; formatVersion: 1 },
        Name
      >;
      sealed: FunctionReference<
        "query",
        "internal",
        { group: string; tenant?: string },
        {
          dekVersion: number;
          formatVersion: 1;
          group: string;
          secrets: Array<{
            ciphertext: string;
            name: string;
            updatedAt: number;
          }>;
          tenant?: string;
        } | null,
        Name
      >;
    };
    rotation: {
      job: FunctionReference<
        "query",
        "internal",
        { jobId: string },
        {
          done: number;
          error?: string;
          finished: boolean;
          finishedAt?: number;
          id: string;
          keyring: string;
          kind: "rotateKek";
          startedAt: number;
          unavailable: Array<{
            group: string;
            reason: string;
            tenant?: string;
          }>;
          unavailableCount: number;
        } | null,
        Name
      >;
      moveGroup: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          group: string;
          hash: string;
          tenant?: string;
          to: string;
        },
        null,
        Name
      >;
      rotateGroup: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          group: string;
          hash: string;
          tenant?: string;
        },
        { dekVersion: number },
        Name
      >;
      rotateKek: FunctionReference<
        "mutation",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          hash: string;
          keyring: string;
        },
        { jobId: string },
        Name
      >;
    };
    secrets: {
      delete: FunctionReference<
        "mutation",
        "internal",
        { group: string; name: string; tenant?: string },
        boolean,
        Name
      >;
      get: FunctionReference<
        "query",
        "internal",
        { group: string; name: string; tenant?: string },
        | { ok: true; updatedAt: number; value: string }
        | { ok: false; reason: "not_found" },
        Name
      >;
      getAction: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          group: string;
          hash: string;
          name: string;
          tenant?: string;
        },
        | { ok: true; updatedAt: number; value: string }
        | { ok: false; reason: "not_found" },
        Name
      >;
      list: FunctionReference<
        "query",
        "internal",
        { group: string; tenant?: string },
        Array<{
          createdAt: number;
          hint?: string;
          name: string;
          updatedAt: number;
        }>,
        Name
      >;
      putAction: FunctionReference<
        "action",
        "internal",
        {
          config: {
            keyrings: Record<
              string,
              | { kek: "env"; releasable?: boolean }
              | {
                  context?: Record<string, string>;
                  credentials: { handle: string; kind: "query" | "action" };
                  kek: "aws-kms";
                  keyId: string;
                  releasable?: boolean;
                }
            >;
            testEndpoints?: Record<string, string>;
          };
          group: string;
          hash: string;
          hint?: "none" | "last4" | "first8" | { text: string };
          keyring?: string;
          name: string;
          tenant?: string;
          value: string;
        },
        null,
        Name
      >;
      putMutation: FunctionReference<
        "mutation",
        "internal",
        {
          group: string;
          hint?: "none" | "last4" | "first8" | { text: string };
          keyring?: string;
          name: string;
          tenant?: string;
          value: string;
        },
        null,
        Name
      >;
    };
  };
