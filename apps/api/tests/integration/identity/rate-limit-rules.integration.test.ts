// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
// The rules of rules.ts against the real Redis store, through the real request pipeline. The
// OAuth endpoints answer with their own protocol errors (unknown client, invalid grant): any
// status other than 429 means the limiter let the request through.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { runMigrations, schema } from "@neotamia/ntauth-database";
import { resetDatabase, testDatabaseUrl } from "@neotamia/ntauth-database/test-support";
import { fixtures } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import { createRuntime, type Runtime } from "@/runtime";
import { RATE_LIMIT_RULES } from "@/security/rate-limit";
import { TEST_ORIGIN, testApiEnv } from "../../support/env";
import { createUserWithPassword } from "../../support/runtime";
import { createIdentityHarness, type IdentityHarness } from "./helpers";

let harness: IdentityHarness;

beforeAll(async () => {
  harness = await createIdentityHarness();
});

afterAll(async () => {
  await harness.runtime.close();
});

beforeEach(async () => {
  await harness.runtime.redis.send("FLUSHDB", []);
  harness.newPeer();
});

const form = (fields: Record<string, string>) => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(fields).toString(),
});

async function send(runtime: Runtime, path: string, init: RequestInit = {}): Promise<number> {
  const response = await runtime.app.handle(new Request(`${TEST_ORIGIN}${path}`, init));
  if (response.status === 429) {
    const retryAfter = Number(response.headers.get("retry-after"));
    expect(retryAfter).toBeGreaterThanOrEqual(1);
  }
  await response.arrayBuffer();
  return response.status;
}

const signInBody = (email: string) => ({
  method: "POST",
  headers: { "content-type": "application/json", origin: TEST_ORIGIN },
  body: JSON.stringify({ email, password: "wrong-password-123" }),
});

describe("SEC-09 OAuth limits by real subject", () => {
  test("SEC-09 300 refresh tokens of 300 families from one IP all pass", async () => {
    const statuses = new Set<number>();
    for (let index = 0; index < 300; index += 1) {
      statuses.add(
        await send(
          harness.runtime,
          "/api/auth/oauth2/token",
          form({ grant_type: "refresh_token", refresh_token: fixtures.opaqueToken(), client_id: "ntscout" })
        )
      );
    }
    expect(statuses.has(429)).toBe(false);
  });

  test("SEC-09 the same refresh token or code presented 11 times in a minute is refused the 11th time", async () => {
    for (const field of ["refresh_token", "code"]) {
      const value = fixtures.opaqueToken();
      const statuses: number[] = [];
      for (let index = 0; index < 11; index += 1) {
        statuses.push(
          await send(
            harness.runtime,
            "/api/auth/oauth2/token",
            form({ grant_type: "x", [field]: value, client_id: "ntscout" })
          )
        );
      }
      expect(statuses.slice(0, 10).every(status => status !== 429)).toBe(true);
      expect(statuses[10]).toBe(429);
    }
  });

  test("SEC-09 61 authorize from one IP: the 61st is refused, another IP passes", async () => {
    const statuses: number[] = [];
    for (let index = 0; index < 61; index += 1) {
      statuses.push(await send(harness.runtime, "/api/auth/oauth2/authorize?client_id=ntscout&response_type=code"));
    }
    expect(statuses.slice(0, 60).every(status => status !== 429)).toBe(true);
    expect(statuses[60]).toBe(429);
    harness.newPeer();
    expect(await send(harness.runtime, "/api/auth/oauth2/authorize?client_id=ntscout&response_type=code")).not.toBe(
      429
    );
  });

  test("SEC-09 no Redis key holds a client_id or a token in clear", async () => {
    const peer = harness.newPeer();
    const token = fixtures.opaqueToken();
    await send(
      harness.runtime,
      "/api/auth/oauth2/token",
      form({ grant_type: "refresh_token", refresh_token: token, client_id: "ntscout" })
    );
    await send(harness.runtime, "/api/auth/oauth2/authorize?client_id=ntscout");
    await send(harness.runtime, "/api/auth/sign-in/email", signInBody("alice@example.test"));
    const keys = (await harness.runtime.redis.send("KEYS", ["ntauth:rl:*"])) as string[];
    expect(keys.length).toBeGreaterThanOrEqual(4);
    for (const key of keys) {
      expect(key).toMatch(/^ntauth:rl:[a-z_]+:[0-9a-f]{64}$/);
      for (const clear of ["ntscout", token, "alice", peer]) expect(key).not.toContain(clear);
    }
    // No rule is keyed by client: no rule reads `client_id` at all.
    expect(RATE_LIMIT_RULES.map(rule => rule.subject.toString()).join("\n")).not.toContain("client_id");
  });
});

describe("SEC-28 and SEC-32 sign-in limits", () => {
  test("SEC-28 11 failed sign-ins of one account from one IP: the 11th is limited", async () => {
    const statuses: number[] = [];
    for (let index = 0; index < 11; index += 1) {
      statuses.push(await send(harness.runtime, "/api/auth/sign-in/email", signInBody("bob@example.test")));
    }
    expect(statuses.slice(0, 10).every(status => status === 401)).toBe(true);
    expect(statuses[10]).toBe(429);
    // The same account from another IP is not locked out by this burst.
    harness.newPeer();
    expect(await send(harness.runtime, "/api/auth/sign-in/email", signInBody("bob@example.test"))).toBe(401);
  });

  test("SEC-28 Redis down: the in-memory fallback keeps limiting failed sign-ins", async () => {
    await runMigrations(testDatabaseUrl());
    const runtime = createRuntime(await testApiEnv({ REDIS_URL: "redis://127.0.0.1:1" }), {
      peerAddress: () => "198.51.100.77",
    });
    try {
      const statuses: number[] = [];
      for (let index = 0; index < 11; index += 1) {
        statuses.push(await send(runtime, "/api/auth/sign-in/email", signInBody("carol@example.test")));
      }
      expect(statuses.slice(0, 10).every(status => status === 401)).toBe(true);
      expect(statuses[10]).toBe(429);
      expect(runtime.metrics.render()).toContain("ntauth_rate_limit_degraded 1");
    } finally {
      await runtime.close();
    }
  });

  test("SEC-32 a spoofed X-Forwarded-For does not reset the sign-in limit", async () => {
    const statuses: number[] = [];
    for (let index = 0; index < 11; index += 1) {
      const init = signInBody("dave@example.test");
      statuses.push(
        await send(harness.runtime, "/api/auth/sign-in/email", {
          ...init,
          headers: { ...(init.headers as Record<string, string>), "x-forwarded-for": `198.51.100.${index + 1}` },
        })
      );
    }
    expect(statuses[10]).toBe(429);
  });

  test("a body without a subject still counts, in a per-IP bucket", async () => {
    const statuses: number[] = [];
    for (let index = 0; index < 11; index += 1) {
      statuses.push(
        await send(harness.runtime, "/api/auth/sign-in/email", {
          method: "POST",
          headers: { "content-type": "application/json", origin: TEST_ORIGIN },
          body: "not json",
        })
      );
    }
    expect(statuses[10]).toBe(429);
  });
});

describe("SEC-25 invitation limits", () => {
  const invitationBody = (token: string, extra: Record<string, string> = {}) => ({
    method: "POST",
    headers: { "content-type": "application/json", origin: TEST_ORIGIN },
    body: JSON.stringify({ token, ...extra }),
  });

  test("SEC-25 the same invitation token is limited per token hash: 5 accepts and 20 previews", async () => {
    const token = fixtures.opaqueToken();
    const accepts: number[] = [];
    for (let index = 0; index < 6; index += 1) {
      accepts.push(
        await send(
          harness.runtime,
          "/api/v1/invitations/accept",
          invitationBody(token, { name: "Eve", password: "x".repeat(16) })
        )
      );
    }
    expect(accepts.slice(0, 5).every(status => status !== 429)).toBe(true);
    expect(accepts[5]).toBe(429);
    // Another token from the same IP is not affected by the first token's bucket.
    expect(await send(harness.runtime, "/api/v1/invitations/accept", invitationBody(fixtures.opaqueToken()))).not.toBe(
      429
    );

    harness.newPeer();
    const previewToken = fixtures.opaqueToken();
    const previews: number[] = [];
    for (let index = 0; index < 21; index += 1) {
      harness.newPeer();
      previews.push(await send(harness.runtime, "/api/v1/invitations/preview", invitationBody(previewToken)));
    }
    expect(previews.slice(0, 20).every(status => status !== 429)).toBe(true);
    expect(previews[20]).toBe(429);
  });

  test("SEC-25 31 invitation requests from one IP with different tokens: the 31st is limited", async () => {
    const statuses: number[] = [];
    for (let index = 0; index < 31; index += 1) {
      statuses.push(await send(harness.runtime, "/api/v1/invitations/preview", invitationBody(fixtures.opaqueToken())));
    }
    expect(statuses.slice(0, 30).every(status => status !== 429)).toBe(true);
    expect(statuses[30]).toBe(429);
    const keys = (await harness.runtime.redis.send("KEYS", ["ntauth:rl:invitation*"])) as string[];
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) expect(key).toMatch(/^ntauth:rl:invitation_[a-z]+:[0-9a-f]{64}$/);
  });
});

describe("SEC-27 sign-in and lockout audit", () => {
  const auditOf = (action: string) =>
    harness.runtime.connection.db.select().from(schema.auditEvents).where(eq(schema.auditEvents.action, action));

  test("SEC-27 crossing a lockout rule writes one rate_limit.locked event per window, without the subject", async () => {
    await resetDatabase(harness.runtime.connection.db);
    const statuses: number[] = [];
    for (let index = 0; index < 13; index += 1) {
      statuses.push(await send(harness.runtime, "/api/auth/sign-in/email", signInBody("frank@example.test")));
    }
    expect(statuses.slice(10)).toEqual([429, 429, 429]);
    const events = await auditOf("rate_limit.locked");
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ outcome: "denied", actorType: "system", resourceId: "auth_sign_in" });
    expect(events[0]?.metadata).toMatchObject({ rule: "auth_sign_in" });
    expect(JSON.stringify(events[0])).not.toContain("frank");
    // An IP-wide rule is not audited: it says nothing about one account.
    const ipRules = RATE_LIMIT_RULES.filter(rule => rule.id.endsWith("_ip"));
    expect(ipRules.length).toBeGreaterThan(0);
    expect(ipRules.every(rule => rule.lockout !== true)).toBe(true);
  });

  test("SEC-27 auth.sign_in is audited on success and refusal, with the account ID and never the email or password", async () => {
    await resetDatabase(harness.runtime.connection.db);
    const user = await createUserWithPassword(harness.runtime);
    const ok = await harness.runtime.app.handle(
      new Request(`${TEST_ORIGIN}/api/auth/sign-in/email`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: TEST_ORIGIN },
        body: JSON.stringify({ email: user.email, password: user.password }),
      })
    );
    expect(ok.status).toBe(200);
    expect(await send(harness.runtime, "/api/auth/sign-in/email", signInBody(user.email))).toBe(401);
    expect(await send(harness.runtime, "/api/auth/sign-in/email", signInBody("nobody@example.test"))).toBe(401);

    const events = await auditOf("auth.sign_in");
    expect(events.map(event => event.outcome).toSorted()).toEqual(["denied", "denied", "success"]);
    const success = events.find(event => event.outcome === "success");
    expect(success).toMatchObject({ actorType: "user", actorUserId: user.id, resourceType: "session" });
    expect(success?.requestId).toBe(ok.headers.get("x-request-id") ?? "");
    const refusals = events.filter(event => event.outcome === "denied");
    expect(refusals.map(event => event.resourceId).toSorted()).toEqual([null, user.id].toSorted());
    for (const event of refusals) expect(event.metadata).toEqual({ reason: "invalid_credentials" });
    const serialized = JSON.stringify(events);
    for (const secret of [user.email, user.password, "wrong-password-123", "nobody@example.test"]) {
      expect(serialized).not.toContain(secret);
    }
  });
});
