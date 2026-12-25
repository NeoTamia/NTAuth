// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import type { RateLimitRule } from "@/security/rate-limit";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime } from "../support/runtime";

const SUBJECT = "subject-that-must-not-appear-in-keys";
const rules: RateLimitRule[] = [
  { id: "test_ping", methods: ["GET"], path: "/api/v1/ping", limit: 3, windowSeconds: 60, subject: () => SUBJECT },
  { id: "test_ip", methods: ["GET"], path: /^\/api\/v1\/ip\//, limit: 1, windowSeconds: 60, subject: ({ ip }) => ip },
];
let runtime: Runtime;
let peer = "203.0.113.20";

beforeAll(async () => {
  runtime = await createTestRuntime({ overrides: { rateLimitRules: rules, peerAddress: () => peer } });
});

afterAll(async () => {
  await runtime.close();
});

const get = (path: string, headers: Record<string, string> = {}) =>
  runtime.app.handle(new Request(`${TEST_ORIGIN}${path}`, { headers }));

describe("rate limits on Redis", () => {
  test("SEC-09 the fourth hit is refused with Retry-After and a problem", async () => {
    for (let index = 0; index < 3; index += 1) expect((await get("/api/v1/ping")).status).toBe(404);
    const refused = await get("/api/v1/ping");
    expect(refused.status).toBe(429);
    const retryAfter = Number(refused.headers.get("retry-after"));
    expect(retryAfter).toBeGreaterThanOrEqual(1);
    expect(retryAfter).toBeLessThanOrEqual(60);
    expect(await refused.json()).toMatchObject({ code: "RATE_LIMITED", retryAfterSeconds: retryAfter });
  });

  test("SEC-09 Redis keys hold hashes only", async () => {
    const keys = (await runtime.redis.send("KEYS", ["ntauth:rl:*"])) as string[];
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) {
      expect(key).not.toContain(SUBJECT);
      expect(key).toMatch(/^ntauth:rl:[a-z_]+:[0-9a-f]{64}$/);
    }
  });

  test("SEC-32 a spoofed X-Forwarded-For does not bypass a per-IP limit", async () => {
    peer = "203.0.113.30";
    expect((await get("/api/v1/ip/a", { "x-forwarded-for": "198.51.100.1" })).status).toBe(404);
    expect((await get("/api/v1/ip/b", { "x-forwarded-for": "198.51.100.2" })).status).toBe(429);
    // Behind a trusted proxy (10.0.0.0/8 in the test env) the forwarded client is the subject.
    peer = "10.0.0.5";
    expect((await get("/api/v1/ip/c", { "x-forwarded-for": "198.51.100.3" })).status).toBe(404);
    expect((await get("/api/v1/ip/d", { "x-forwarded-for": "198.51.100.4" })).status).toBe(404);
    expect((await get("/api/v1/ip/e", { "x-forwarded-for": "198.51.100.4" })).status).toBe(429);
  });
});
