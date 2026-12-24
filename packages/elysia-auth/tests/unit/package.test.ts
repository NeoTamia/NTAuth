import { expect, test } from "bun:test";
import * as entry from "@/index";

test("exports its public entry point", () => {
  expect(Object.keys(entry).length).toBeGreaterThan(0);
});
