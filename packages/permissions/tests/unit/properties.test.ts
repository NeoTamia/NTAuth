// Evaluator properties (NTAUTH-82 to 86) checked on random statement sets: deny-first, order
// independence, no allow without a matching Allow. Deterministic generator: a failure reproduces.
import { describe, expect, test } from "bun:test";
import { evaluatePolicy, matchesPolicyIdentifier, type PolicyStatement } from "@/index";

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

const ACTIONS = ["ntscout:report:read", "ntscout:report:write", "ntscout:report:*", "ntscout:*"];
const RESOURCES = ["ntscout:report:1", "ntscout:report:2", "ntscout:report:*", "ntscout:*"];
const context = { user: { email: "alice@example.test", email_verified: true }, organization: { role: "member" } };

function generator(seed: number) {
  const next = random(seed);
  const pick = <T>(values: readonly T[]) => values[Math.floor(next() * values.length)] as T;
  const statement = (): PolicyStatement => ({
    effect: next() < 0.5 ? "Allow" : "Deny",
    actions: [pick(ACTIONS)],
    resources: [pick(RESOURCES)],
    ...(next() < 0.3 ? { conditions: { StringLike: { "user.email": pick(["*@example.test", "*@other.test"]) } } } : {}),
  });
  const statements = () => Array.from({ length: Math.floor(next() * 6) }, statement);
  const shuffle = <T>(values: T[]) =>
    values
      .map(value => [next(), value] as const)
      .toSorted((a, b) => a[0] - b[0])
      .map(entry => entry[1]);
  return { statement, statements, shuffle, pick };
}

const request = (statements: readonly PolicyStatement[]) =>
  evaluatePolicy({ action: "ntscout:report:read", resource: "ntscout:report:1", context, statements });

describe("evaluator properties", () => {
  test("decisions do not depend on statement order", () => {
    const gen = generator(1);
    for (let index = 0; index < 2_000; index += 1) {
      const statements = gen.statements();
      expect(request(gen.shuffle([...statements])).allowed).toBe(request(statements).allowed);
    }
  });

  test("a matching Deny always wins, and an Allow is never granted without a matching Allow", () => {
    const gen = generator(2);
    const deny: PolicyStatement = { effect: "Deny", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] };
    for (let index = 0; index < 2_000; index += 1) {
      const statements = gen.statements();
      expect(request([...statements, deny]).allowed).toBe(false);
      const decision = request(statements);
      if (decision.allowed) expect(decision.matchedAllowStatements.length).toBeGreaterThan(0);
      if (!statements.some(statement => statement.effect === "Allow")) expect(decision.allowed).toBe(false);
    }
  });

  test("adding a statement for another action never changes the decision", () => {
    const gen = generator(3);
    const unrelated: PolicyStatement = { effect: "Deny", actions: ["ntscout:report:write"], resources: ["ntscout:*"] };
    for (let index = 0; index < 2_000; index += 1) {
      const statements = gen.statements();
      expect(request([...statements, unrelated]).allowed).toBe(request(statements).allowed);
    }
  });

  test("a terminal wildcard covers longer identifiers only, never its own prefix", () => {
    expect(matchesPolicyIdentifier("ntscout:report:*", "ntscout:report:1")).toBe(true);
    expect(matchesPolicyIdentifier("ntscout:report:*", "ntscout:report:")).toBe(false);
    expect(matchesPolicyIdentifier("ntscout:report:*", "ntscout:reports:1")).toBe(false);
    expect(matchesPolicyIdentifier("ntscout:*", "other:report:1")).toBe(false);
  });
});
