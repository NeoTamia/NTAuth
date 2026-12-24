import { expect, test } from "bun:test";

test("worker workspace is wired", () => {
  expect(typeof Bun.serve).toBe("function");
});
