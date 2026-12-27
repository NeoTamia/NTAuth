// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { EffectivePoliciesSchema, MemberEffectivePoliciesSchema } from "@neotamia/ntauth-contracts";
import { schema } from "@neotamia/ntauth-database";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createLogger } from "@neotamia/ntauth-observability";
import { evaluatePolicy, type PolicyConditionContext, type PolicyStatement } from "@neotamia/permissions";
import { and, eq } from "drizzle-orm";
import { Value } from "typebox/value";
import { createIamInvalidation } from "@/iam/cache";
import type { Runtime } from "@/runtime";
import { createTestAccessTokens } from "../../support/access-token";
import { TEST_ISSUER } from "../../support/env";
import { browser, createTestRuntime } from "../../support/runtime";
import {
  DENY_DOCUMENT,
  READ_DOCUMENT,
  createIamWorld,
  effectiveWithToken,
  type IamWorld,
  type TestTokens,
} from "./world";

let runtime: Runtime;
let tokens: TestTokens;
let world: IamWorld;
const queries: string[] = [];

beforeAll(async () => {
  tokens = await createTestAccessTokens(TEST_ISSUER);
  runtime = await createTestRuntime({
    overrides: {
      accessTokenVerifier: tokens.verifier,
      onQuery: query => queries.push(query),
      logger: createLogger("api", { minLevel: "warn" }),
    },
  });
});

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(runtime.connection.db);
  await runtime.redis.send("FLUSHDB", []);
  world = await createIamWorld(runtime, tokens);
});

async function grant(userId: string, organizationId = world.acme.id) {
  const response = await world.clients.owner.post(`/api/v1/organizations/${organizationId}/service-grants`, {
    service: "ntscout",
    userId,
  });
  expect(response.status).toBe(201);
  return response.body as { id: string };
}

async function policy(name: string, document: unknown = READ_DOCUMENT) {
  const response = await world.clients.admin.post(`/api/v1/organizations/${world.acme.id}/policies`, {
    service: "ntscout",
    name,
    document,
  });
  expect(response.status).toBe(201);
  return response.body as { id: string; currentVersion: number };
}

async function attach(policyId: string, principal: unknown) {
  const response = await world.clients.admin.post(`/api/v1/policies/${policyId}/attachments`, { principal });
  expect(response.status).toBe(201);
  return response.body as { id: string };
}

function decide(body: { statements: unknown[]; conditionContext?: unknown }, resource = "ntscout:report:42") {
  return evaluatePolicy({
    action: "ntscout:report:read",
    resource,
    statements: body.statements as PolicyStatement[],
    context: body.conditionContext as PolicyConditionContext,
  }).allowed;
}

describe("P6 IAM preparation of NTScout, effective policies", () => {
  test("P6 grant, policy, role attachment: the Bearer call returns the statements and the condition context", async () => {
    const { acme, people, clients } = world;
    await grant(people.alice.id);
    const read = await policy("Lecture des rapports");
    await attach(read.id, { type: "role", role: "member" });

    const token = await world.tokenFor(people.alice.id, acme.id);
    const response = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(response.status).toBe(200);
    expect(Value.Check(EffectivePoliciesSchema, response.body)).toBe(true);
    expect(response.headers.get("cache-control")).toBe("private, no-cache");
    expect(response.headers.get("etag")).toBe(response.body.etag);
    expect(response.body.policies.map(entry => entry.name)).toEqual(["Lecture des rapports"]);
    expect(response.body.conditionContext).toEqual({
      user: { id: people.alice.id, name: "Alice Member", email: people.alice.email, email_verified: true },
      organization: { id: acme.id, slug: acme.slug, role: "member" },
      service: { key: "ntscout" },
    });
    expect(decide(response.body)).toBe(true);

    // The session path reads the same document for oneself.
    const own = await clients.alice.get(`/api/v1/iam/effective-policies?organization_id=${acme.id}&service=ntscout`);
    expect(own.status).toBe(200);
    expect((own.body as { etag: string }).etag).toBe(response.body.etag);

    // Admin view of the member, with the origin of each policy (spec 5.4).
    const view = await clients.owner.get(
      `/api/v1/organizations/${acme.id}/members/${people.alice.id}/effective-policies?service=ntscout`
    );
    expect(view.status).toBe(200);
    expect(Value.Check(MemberEffectivePoliciesSchema, view.body)).toBe(true);
    expect(view.body).toMatchObject({
      access: "granted",
      grantStatus: "active",
      policies: [{ id: read.id, sources: [{ type: "role", role: "member" }] }],
    });
  });

  test("without an active grant the lists are empty; inactive members, organizations and services get nothing", async () => {
    const { acme, people, clients, db } = world;
    const read = await policy("Lecture");
    await attach(read.id, { type: "role", role: "member" });
    const token = await world.tokenFor(people.alice.id, acme.id);
    const empty = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(empty.status).toBe(200);
    expect(empty.body.statements).toEqual([]);
    expect(empty.body.policies).toEqual([]);
    const view = await clients.admin.get(
      `/api/v1/organizations/${acme.id}/members/${people.alice.id}/effective-policies?service=ntscout`
    );
    expect(view.body).toMatchObject({ access: "no_grant", grantStatus: null, policies: [] });

    await grant(people.alice.id);
    const invalidation = createIamInvalidation(runtime.redis);
    await db
      .update(schema.organizationMembers)
      .set({ status: "suspended" })
      .where(
        and(
          eq(schema.organizationMembers.organizationId, acme.id),
          eq(schema.organizationMembers.userId, people.alice.id)
        )
      );
    await invalidation.invalidate([{ kind: "member", organizationId: acme.id, userId: people.alice.id }]);
    const suspended = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(suspended.status).toBe(403);
    expect(suspended.body.code).toBe("FORBIDDEN");
    const suspendedView = await clients.admin.get(
      `/api/v1/organizations/${acme.id}/members/${people.alice.id}/effective-policies?service=ntscout`
    );
    expect(suspendedView.body).toMatchObject({ access: "inactive", grantStatus: "active", policies: [] });
  });

  test("effective policies are the deduplicated union of user, role and group attachments, sorted by name", async () => {
    const { acme, people, clients } = world;
    await grant(people.alice.id);
    const zeta = await policy("Zeta");
    const alpha = await policy("Alpha", DENY_DOCUMENT);
    const group = await clients.admin.post(`/api/v1/organizations/${acme.id}/groups`, { name: "Auditeurs" });
    const groupId = (group.body as { id: string }).id;
    expect(
      (await clients.admin.request(`/api/v1/groups/${groupId}/members/${people.alice.id}`, { method: "PUT", json: {} }))
        .status
    ).toBe(200);
    await attach(zeta.id, { type: "user", userId: people.alice.id });
    await attach(zeta.id, { type: "role", role: "member" });
    await attach(zeta.id, { type: "group", groupId });
    await attach(alpha.id, { type: "group", groupId });

    const token = await world.tokenFor(people.alice.id, acme.id);
    const response = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(response.body.policies.map(entry => entry.name)).toEqual(["Alpha", "Zeta"]);
    expect(response.body.statements).toHaveLength(2);
    expect(decide(response.body)).toBe(true);
    expect(decide(response.body, "ntscout:report:archived")).toBe(false);

    const view = await clients.admin.get(
      `/api/v1/organizations/${acme.id}/members/${people.alice.id}/effective-policies?service=ntscout`
    );
    const sources = (view.body as { policies: { name: string; sources: { type: string }[] }[] }).policies.find(
      entry => entry.name === "Zeta"
    )?.sources;
    expect(sources?.map(source => source.type).toSorted()).toEqual(["group", "role", "user"]);
  });

  test("ETag: same snapshot, same validator; If-None-Match (strong, weak, list) answers 304", async () => {
    const { acme, people } = world;
    await grant(people.alice.id);
    await attach((await policy("Lecture")).id, { type: "role", role: "member" });
    const token = await world.tokenFor(people.alice.id, acme.id);
    const first = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    await runtime.redis.send("FLUSHDB", []);
    const second = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(second.body.etag).toBe(first.body.etag);
    for (const header of [first.body.etag, `W/${first.body.etag}`, `"other", ${first.body.etag}`, "*"]) {
      const cached = await effectiveWithToken(runtime, token, { organizationId: acme.id }, { "if-none-match": header });
      expect(cached.status).toBe(304);
      expect(cached.headers.get("etag")).toBe(first.body.etag);
      expect(cached.headers.get("cache-control")).toBe("private, no-cache");
    }
    const stale = await effectiveWithToken(runtime, token, { organizationId: acme.id }, { "if-none-match": '"stale"' });
    expect(stale.status).toBe(200);
  });
});

describe("effective policies refusals (P7 negative cases)", () => {
  test("a token of another organization or service, a bad token and no credentials are refused", async () => {
    const { acme, globex, people } = world;
    await grant(people.alice.id);
    const acmeToken = await world.tokenFor(people.alice.id, acme.id);

    const otherOrganization = await effectiveWithToken(runtime, acmeToken, { organizationId: globex.id });
    expect(otherOrganization.status).toBe(403);
    expect(otherOrganization.body.code).toBe("FORBIDDEN");

    const otherService = await effectiveWithToken(runtime, acmeToken, { organizationId: acme.id, service: "other" });
    expect(otherService.status).toBe(403);

    const wrongAudience = await world.tokenFor(people.alice.id, acme.id, { aud: "urn:neotamia:service:other" });
    const audience = await effectiveWithToken(runtime, wrongAudience, { organizationId: acme.id });
    expect(audience.status).toBe(401);
    expect(audience.body.code).toBe("INVALID_TOKEN");

    const forged = await effectiveWithToken(runtime, `${acmeToken.slice(0, -4)}AAAA`, { organizationId: acme.id });
    expect(forged.status).toBe(401);
    expect(forged.body.code).toBe("INVALID_TOKEN");
    expect(forged.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');

    const expired = await world.tokenFor(people.alice.id, acme.id, { expiresIn: "-1m" });
    expect((await effectiveWithToken(runtime, expired, { organizationId: acme.id })).status).toBe(401);

    // A non-Bearer Authorization header never falls back to the session cookie.
    const basic = await world.clients.alice.get(
      `/api/v1/iam/effective-policies?organization_id=${acme.id}&service=ntscout`,
      { headers: { authorization: "Basic dXNlcjpwYXNz" } }
    );
    expect(basic.status).toBe(401);

    const anonymous = await browser(runtime).get(
      `/api/v1/iam/effective-policies?organization_id=${acme.id}&service=ntscout`
    );
    expect(anonymous.status).toBe(401);
    expect(anonymous.problem?.code).toBe("AUTHENTICATION_REQUIRED");
  });

  test("SEC-29 a session reading another organization's effective policies gets 404", async () => {
    const { acme, clients, people } = world;
    const outsider = await clients.globexOwner.get(
      `/api/v1/iam/effective-policies?organization_id=${acme.id}&service=ntscout`
    );
    expect(outsider.status).toBe(404);
    const unknown = await clients.globexOwner.get(
      `/api/v1/iam/effective-policies?organization_id=${crypto.randomUUID()}&service=ntscout`
    );
    expect(unknown.status).toBe(404);
    const view = await clients.globexOwner.get(
      `/api/v1/organizations/${acme.id}/members/${people.alice.id}/effective-policies?service=ntscout`
    );
    expect(view.status).toBe(404);
  });
});

describe("invalidation published after each mutation", () => {
  test("SEC-19 revocations, versions, detachments and status changes are visible on the next call", async () => {
    const { acme, people, clients } = world;
    const grantRow = await grant(people.alice.id);
    const read = await policy("Lecture");
    const attachment = await attach(read.id, { type: "user", userId: people.alice.id });
    const token = await world.tokenFor(people.alice.id, acme.id);
    const call = () => effectiveWithToken(runtime, token, { organizationId: acme.id });

    const initial = await call();
    expect(decide(initial.body)).toBe(true);
    expect((await call()).body.etag).toBe(initial.body.etag); // served from the cache

    const version = await clients.admin.post(`/api/v1/policies/${read.id}/versions`, {
      document: DENY_DOCUMENT,
      expectedVersion: 1,
    });
    expect(version.status).toBe(201);
    const denied = await call();
    expect(denied.body.policies[0]?.version).toBe(2);
    expect(decide(denied.body)).toBe(false);

    expect(
      (await clients.admin.post(`/api/v1/policies/${read.id}/rollback`, { targetVersion: 1, expectedVersion: 2 }))
        .status
    ).toBe(201);
    expect(decide((await call()).body)).toBe(true);

    expect((await clients.admin.patch(`/api/v1/policies/${read.id}`, { status: "inactive" })).status).toBe(200);
    expect((await call()).body.policies).toEqual([]);
    expect((await clients.admin.patch(`/api/v1/policies/${read.id}`, { status: "active" })).status).toBe(200);
    expect((await call()).body.policies).toHaveLength(1);

    expect((await clients.admin.delete(`/api/v1/attachments/${attachment.id}`)).status).toBe(204);
    expect((await call()).body.policies).toEqual([]);
    await attach(read.id, { type: "role", role: "member" });
    expect((await call()).body.policies).toHaveLength(1);

    expect((await clients.admin.patch(`/api/v1/service-grants/${grantRow.id}`, { status: "inactive" })).status).toBe(
      200
    );
    expect((await call()).body.statements).toEqual([]);
    expect((await clients.admin.patch(`/api/v1/service-grants/${grantRow.id}`, { status: "active" })).status).toBe(200);
    expect((await call()).body.statements).toHaveLength(1);

    // P7 step 10: revoking the grant empties the statements at once.
    expect((await clients.admin.delete(`/api/v1/service-grants/${grantRow.id}`)).status).toBe(204);
    const revoked = await call();
    expect(revoked.status).toBe(200);
    expect(revoked.body.statements).toEqual([]);
    expect(revoked.body.etag).not.toBe(initial.body.etag);
  });

  test("group membership changes and group deletion reach the members", async () => {
    const { acme, people, clients } = world;
    await grant(people.bob.id);
    const read = await policy("Lecture");
    const group = (await clients.admin.post(`/api/v1/organizations/${acme.id}/groups`, { name: "Lecteurs" })).body as {
      id: string;
    };
    await attach(read.id, { type: "group", groupId: group.id });
    const token = await world.tokenFor(people.bob.id, acme.id);
    const call = () => effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect((await call()).body.policies).toEqual([]);
    await clients.admin.request(`/api/v1/groups/${group.id}/members/${people.bob.id}`, { method: "PUT", json: {} });
    expect((await call()).body.policies).toHaveLength(1);
    expect((await clients.admin.delete(`/api/v1/groups/${group.id}/members/${people.bob.id}`)).status).toBe(204);
    expect((await call()).body.policies).toEqual([]);
    await clients.admin.request(`/api/v1/groups/${group.id}/members/${people.bob.id}`, { method: "PUT", json: {} });
    expect((await call()).body.policies).toHaveLength(1);
    expect((await clients.admin.delete(`/api/v1/groups/${group.id}`)).status).toBe(204);
    expect((await call()).body.policies).toEqual([]);
  });

  test("a service deactivation cuts every organization off", async () => {
    const { acme, people, clients } = world;
    await grant(people.alice.id);
    await attach((await policy("Lecture")).id, { type: "role", role: "member" });
    const token = await world.tokenFor(people.alice.id, acme.id);
    expect((await effectiveWithToken(runtime, token, { organizationId: acme.id })).status).toBe(200);
    expect((await clients.platformAdmin.patch("/api/v1/services/ntscout", { status: "inactive" })).status).toBe(200);
    expect((await effectiveWithToken(runtime, token, { organizationId: acme.id })).status).toBe(403);
  });
});

describe("SEC-14 bounded hot path", () => {
  test("SEC-14 a cache hit runs no SQL, a miss runs one resolution statement", async () => {
    const { acme, people } = world;
    await grant(people.alice.id);
    await attach((await policy("Lecture")).id, { type: "role", role: "member" });
    const token = await world.tokenFor(people.alice.id, acme.id);

    queries.length = 0;
    const miss = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(miss.status).toBe(200);
    // The test verifier runs no SQL; L4's real verifier adds its one query (SEC-14).
    expect(queries).toHaveLength(1);

    queries.length = 0;
    const hit = await effectiveWithToken(runtime, token, { organizationId: acme.id });
    expect(hit.body.etag).toBe(miss.body.etag);
    expect(queries).toHaveLength(0);
    expect(runtime.metrics.render()).toContain('ntauth_iam_cache_requests_total{result="hit"}');
  });

  test("SEC-14 entries expire with the TTL and live under the current generations", async () => {
    const { acme, people } = world;
    await grant(people.alice.id);
    const token = await world.tokenFor(people.alice.id, acme.id);
    await effectiveWithToken(runtime, token, { organizationId: acme.id });
    const keys = (await runtime.redis.send("KEYS", ["ntauth:iam:eff:*"])) as string[];
    expect(keys).toHaveLength(1);
    const ttl = (await runtime.redis.send("TTL", [keys[0] ?? ""])) as number;
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(5);
    // No secret and no token in Redis: keys carry IDs only, values the public response.
    expect(keys[0]).not.toContain(token.slice(0, 20));
  });
});
