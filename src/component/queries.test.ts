/// <reference types="vite/client" />
import { convexTest } from "convex-test";
import { describe, expect, test } from "vitest";
import { register } from "../test.js";
import schema from "./schema.js";

describe("component", () => {
  test('ping returns "ok"', async () => {
    const t = convexTest(schema, import.meta.glob("./**/*.ts"));
    const component = register(t, "secrets");
    expect(await t.query(component.queries.ping, {})).toBe("ok");
  });
});
