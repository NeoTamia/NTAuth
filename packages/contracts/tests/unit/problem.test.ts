import { expect, test } from "bun:test";
import { Value } from "typebox/value";
import { ApiProblemSchema } from "@/index";

test("accepts an RFC 9457 problem", () => {
  expect(Value.Check(ApiProblemSchema, { type: "not-found", code: "NOT_FOUND", title: "Not found", status: 404 })).toBe(
    true
  );
});
