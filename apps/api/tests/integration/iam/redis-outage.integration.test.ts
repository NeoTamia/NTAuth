// SEC-28: with Redis unreachable, effective policies come from PostgreSQL, mutations still commit
// and nothing is ever granted on error.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { resetDatabase, testDatabaseUrl } from "@neotamia/ntauth-database/test-support";
import { runMigrations } from "@neotamia/ntauth-database";
import { createLogger } from "@neotamia/ntauth-observability";
import { createIamInvalidation, createEffectivePolicyCache } from "@/iam/cache";
import { createRuntime, type Runtime } from "@/runtime";
import { createTestAccessTokens } from "../../support/access-token";
import { TEST_ISSUER, testApiEnv } from "../../support/env";
import { READ_DOCUMENT, createIamWorld, effectiveWithToken, type IamWorld } from "./world";

let runtime: Runtime;
let world: IamWorld;
const warnings: string[] = [];

beforeAll(async () => {
  await runMigrations(testDatabaseUrl());
  const tokens = await createTestAccessTokens(TEST_ISSUER);
  // Port 1 refuses connections at once: the closest stand-in for a Redis that is down.
  runtime = createRuntime(await testApiEnv({ REDIS_URL: "redis://127.0.0.1:1" }), {
    peerAddress: () => "203.0.113.10",
    accessTokenVerifier: tokens.verifier,
    logger: createLogger("api", {
      minLevel: "warn",
      sink: line => warnings.push((JSON.parse(line) as { event: string }).event),
    }),
  });
  await resetDatabase(runtime.connection.db);
  world = await createIamWorld(runtime, tokens);
});

afterAll(async () => {
  await runtime.close();
});

describe("SEC-28 Redis outage", () => {
  test("SEC-28 effective policies are resolved from PostgreSQL and follow every change", async () => {
    const { acme, people, clients } = world;
    const grant = await clients.admin.post(`/api/v1/organizations/${acme.id}/service-grants`, {
      service: "ntscout",
      userId: people.alice.id,
    });
    expect(grant.status).toBe(201);
    const policy = await clients.admin.post(`/api/v1/organizations/${acme.id}/policies`, {
      service: "ntscout",
      name: "Lecture",
      document: READ_DOCUMENT,
    });
    await clients.admin.post(`/api/v1/policies/${(policy.body as { id: string }).id}/attachments`, {
      principal: { type: "role", role: "member" },
    });
    const token = await world.tokenFor(people.alice.id, acme.id);
    const before = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(before.status).toBe(200);
    expect(before.body.statements).toHaveLength(1);
    expect(runtime.metrics.render()).toContain('ntauth_iam_cache_requests_total{result="bypass"}');
    expect(runtime.metrics.render()).toContain("ntauth_iam_cache_degraded 1");
    expect(warnings).toContain("iam.cache.degraded");

    // The revocation commits although its invalidation cannot be published; the next read sees it.
    const revoked = await clients.admin.delete(`/api/v1/service-grants/${(grant.body as { id: string }).id}`);
    expect(revoked.status).toBe(204);
    const after = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(after.status).toBe(200);
    expect(after.body.statements).toEqual([]);

    // Refusals stay refusals.
    const other = await effectiveWithToken(runtime, token, { organizationId: world.globex.id });
    expect(other.status).toBe(403);
  });

  test("SEC-28 the invalidation never throws and the cache never answers from a failing Redis", async () => {
    // runtime.ts (frozen) builds the invalidation with its own logger; the integrator passes the
    // runtime logger at the merge. Here the logger is injected to observe the failure.
    const events: string[] = [];
    const invalidation = createIamInvalidation(runtime.redis, {
      logger: createLogger("api", { sink: line => events.push((JSON.parse(line) as { event: string }).event) }),
      retryDelayMs: 1,
    });
    await invalidation.invalidate([{ kind: "member", organizationId: world.acme.id, userId: world.people.bob.id }]);
    expect(events).toEqual(["iam.invalidation.failed"]);
    const cache = createEffectivePolicyCache({
      redis: runtime.redis,
      db: runtime.connection.db,
      logger: createLogger("api", { sink: () => {} }),
      metrics: runtime.metrics,
    });
    expect(
      await cache.get({ userId: world.people.globexOwner.id, organizationId: world.acme.id, service: "ntscout" })
    ).toBeNull();
  });
});
