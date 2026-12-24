import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { evaluatePolicyConditions, matchesGlob } from "@/index";

// Reference semantics: the v1 regex translation, kept here (tests only) as the oracle. `s` makes
// `*` and `?` span line terminators, like the iterative matcher.
function referenceGlob(pattern: string, value: string): boolean {
  let source = "^";
  for (const character of pattern) {
    if (character === "*") source += ".*";
    else if (character === "?") source += ".";
    else source += character.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
  }
  return new RegExp(`${source}$`, "su").test(value);
}

// Deterministic generator (mulberry32) so a failure is reproducible from its seed.
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("SEC-05 linear glob matcher", () => {
  test("SEC-05 agrees with the reference regex on 10 000 random pairs", () => {
    const next = random(20261225);
    const alphabet = ["a", "b", "é", "😀", ".", "\\", "\n"];
    const pick = (symbols: string[], length: number) =>
      Array.from({ length }, () => symbols[Math.floor(next() * symbols.length)]).join("");
    for (let index = 0; index < 10_000; index += 1) {
      const pattern = pick([...alphabet, "*", "?"], Math.floor(next() * 12));
      const value = pick(alphabet, Math.floor(next() * 12));
      const expected = referenceGlob(pattern, value);
      if (matchesGlob(pattern, value) !== expected) {
        throw new Error(`mismatch for pattern ${JSON.stringify(pattern)} and value ${JSON.stringify(value)}`);
      }
    }
  });

  test("SEC-05 matches whole values, ? is one code point", () => {
    expect(matchesGlob("*@example.test", "alice@example.test")).toBe(true);
    expect(matchesGlob("*@example.test", "alice@example.test.evil")).toBe(false);
    expect(matchesGlob("a?c", "a😀c")).toBe(true);
    expect(matchesGlob("a?c", "ac")).toBe(false);
    expect(matchesGlob("", "")).toBe(true);
    expect(matchesGlob("*", "")).toBe(true);
    expect(matchesGlob("a.c", "abc")).toBe(false);
  });

  test("SEC-05 adversarial patterns stay under 1 ms each and 500 ms for 10 000", () => {
    const hostile = "*a*a*a*a*a*a*a*a*b";
    const value = "a".repeat(60);
    const tenStars = "*x*x*x*x*x*x*x*x*x*y";
    const long = "x".repeat(256);
    for (const [pattern, input] of [
      [hostile, value],
      [tenStars, long],
    ] as const) {
      const started = performance.now();
      expect(matchesGlob(pattern, input)).toBe(false);
      expect(performance.now() - started).toBeLessThan(1);
    }
    const started = performance.now();
    for (let index = 0; index < 10_000; index += 1) {
      matchesGlob(index % 2 === 0 ? hostile : tenStars, index % 2 === 0 ? value : long);
    }
    expect(performance.now() - started).toBeLessThan(500);
  });

  test("SEC-05 StringLike conditions use the linear matcher", () => {
    const conditions = { StringLike: { "user.email": "*a*a*a*a*a*a*a*a*b" } };
    const started = performance.now();
    expect(evaluatePolicyConditions(conditions, { user: { email: "a".repeat(250) } })).toBe(false);
    expect(performance.now() - started).toBeLessThan(5);
  });

  test("SEC-05 no RegExp is built from policy data in the sources", () => {
    const sources = join(import.meta.dir, "../../src");
    for (const file of readdirSync(sources)) {
      expect(readFileSync(join(sources, file), "utf8")).not.toContain("new RegExp(");
    }
  });
});
