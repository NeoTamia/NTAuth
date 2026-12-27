// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import {
  ApiProblemSchema,
  AttachmentPageSchema,
  CatalogPageSchema,
  GroupMemberPageSchema,
  GroupPageSchema,
  GroupSchema,
  PolicyPageSchema,
  PolicySchema,
  PolicyVersionPageSchema,
  ServiceGrantPageSchema,
  ServicePageSchema,
  ServiceSchema,
  problemType,
} from "@neotamia/ntauth-contracts";
import { schema } from "@neotamia/ntauth-database";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createLogger } from "@neotamia/ntauth-observability";
import { and, asc, eq, like } from "drizzle-orm";
import { Value } from "typebox/value";
import type { Runtime } from "@/runtime";
import { createTestAccessTokens } from "../../support/access-token";
import { TEST_ISSUER } from "../../support/env";
import { browser, createTestRuntime } from "../../support/runtime";
import { DENY_DOCUMENT, READ_DOCUMENT, createIamWorld, type Client, type IamWorld } from "./world";

let runtime: Runtime;
let world: IamWorld;

beforeAll(async () => {
  const tokens = await createTestAccessTokens(TEST_ISSUER);
  runtime = await createTestRuntime({
    overrides: { accessTokenVerifier: tokens.verifier, logger: createLogger("api", { minLevel: "warn" }) },
  });
});

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(runtime.connection.db);
  await runtime.redis.send("FLUSHDB", []);
  const tokens = await createTestAccessTokens(TEST_ISSUER);
  world = await createIamWorld(runtime, tokens);
});

function expectProblem(response: { status: number; headers: Headers; body: unknown }, status: number, code: string) {
  expect(response.status).toBe(status);
  expect(Value.Check(ApiProblemSchema, response.body)).toBe(true);
  const problem = response.body as { code: string; type: string; requestId: string };
  expect(problem.code).toBe(code);
  expect(problem.type).toBe(problemType(code));
  expect(problem.requestId).toBe(response.headers.get("x-request-id") ?? "missing");
}

async function auditOf(action: string) {
  return runtime.connection.db
    .select()
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.action, action))
    .orderBy(asc(schema.auditEvents.createdAt));
}

function addCatalogEntry(client: Client, kind: string, identifier: string) {
  return client.post("/api/v1/services/ntscout/catalog", { kind, identifier });
}

async function createPolicy(client: Client, name = "Lecture", document: unknown = READ_DOCUMENT) {
  return client.post(`/api/v1/organizations/${world.acme.id}/policies`, { service: "ntscout", name, document });
}

describe("services and catalogue", () => {
  test("any session lists services and their catalogue; only an elevated platform admin creates a service", async () => {
    const { clients, people } = world;
    const list = await clients.alice.get("/api/v1/services");
    expect(list.status).toBe(200);
    expect(Value.Check(ServicePageSchema, list.body)).toBe(true);
    expect(list.body).toMatchObject({
      items: [{ key: "ntscout", owner: { userId: people.serviceOwner.id, name: "Sam Service" } }],
      nextCursor: null,
    });
    const catalogue = await clients.alice.get("/api/v1/services/ntscout/catalog?kind=action");
    expect(Value.Check(CatalogPageSchema, catalogue.body)).toBe(true);
    expect((catalogue.body as { items: { identifier: string }[] }).items.map(entry => entry.identifier)).toEqual([
      "ntscout:report:read",
      "ntscout:report:write",
    ]);
    const paged = await clients.alice.get("/api/v1/services/ntscout/catalog?limit=3");
    const next = (paged.body as { nextCursor: string }).nextCursor;
    expect(next).toBeString();
    const rest = await clients.alice.get(`/api/v1/services/ntscout/catalog?limit=3&cursor=${next}`);
    expect((rest.body as { items: unknown[]; nextCursor: null }).items).toHaveLength(1);
    expectProblem(await clients.alice.get("/api/v1/services/ntscout/catalog?cursor=forged"), 422, "VALIDATION_ERROR");
    expectProblem(await clients.alice.get("/api/v1/services/unknown/catalog"), 404, "NOT_FOUND");

    const body = { key: "ntmetrics", name: "NTMetrics", ownerUserId: people.serviceOwner.id };
    expectProblem(await clients.owner.post("/api/v1/services", body), 403, "FORBIDDEN");
    expect((await auditOf("service.created")).filter(event => event.outcome === "denied")).toHaveLength(1);
    expectProblem(
      await clients.platformAdmin.post("/api/v1/services", { ...body, key: "ntscout" }),
      409,
      "SERVICE_KEY_TAKEN"
    );
    expectProblem(
      await clients.platformAdmin.post("/api/v1/services", { ...body, ownerUserId: "nobody" }),
      422,
      "PRINCIPAL_INVALID"
    );
    expect((await clients.platformAdmin.post("/api/v1/services", body)).status).toBe(201);
  });

  test("NTAUTH-132 GET /services/:serviceKey: any session reads a service, like the list", async () => {
    const { clients, people } = world;
    const listed = ((await clients.alice.get("/api/v1/services")).body as { items: unknown[] }).items[0];
    for (const client of [clients.alice, clients.globexOwner, clients.platformAdmin]) {
      const read = await client.get("/api/v1/services/ntscout");
      expect(read.status).toBe(200);
      expect(Value.Check(ServiceSchema, read.body)).toBe(true);
      expect(read.body).toEqual(listed);
    }
    expect(listed).toMatchObject({ key: "ntscout", owner: { userId: people.serviceOwner.id } });
    expectProblem(await clients.alice.get("/api/v1/services/unknown"), 404, "NOT_FOUND");
    expectProblem(await clients.alice.get("/api/v1/services/Not_A_Key"), 422, "VALIDATION_ERROR");
    expectProblem(await browser(runtime).get("/api/v1/services/ntscout"), 401, "AUTHENTICATION_REQUIRED");
  });

  test("the owner renames and manages the catalogue; ownership and status stay with platform admins", async () => {
    const { clients, people } = world;
    expect((await clients.serviceOwner.patch("/api/v1/services/ntscout", { name: "NTScout 2" })).body).toMatchObject({
      name: "NTScout 2",
    });
    expectProblem(
      await clients.serviceOwner.patch("/api/v1/services/ntscout", { status: "inactive" }),
      403,
      "FORBIDDEN"
    );
    expectProblem(
      await clients.serviceOwner.patch("/api/v1/services/ntscout", { ownerUserId: people.owner.id }),
      403,
      "FORBIDDEN"
    );
    expectProblem(await clients.owner.patch("/api/v1/services/ntscout", { name: "Hijack" }), 403, "FORBIDDEN");
    expectProblem(await clients.owner.patch("/api/v1/services/unknown", { name: "X" }), 404, "NOT_FOUND");
    expect(
      (await clients.platformAdmin.patch("/api/v1/services/ntscout", { ownerUserId: people.owner.id })).body
    ).toMatchObject({ owner: { userId: people.owner.id } });

    // Catalogue entries: owner only, identifiers of the service, no duplicates.
    expectProblem(await addCatalogEntry(clients.serviceOwner, "action", "ntscout:report:delete"), 403, "FORBIDDEN");
    expect((await addCatalogEntry(clients.owner, "action", "ntscout:report:delete")).status).toBe(201);
    expectProblem(await addCatalogEntry(clients.owner, "action", "ntscout:report:delete"), 409, "CATALOG_ENTRY_EXISTS");
    expectProblem(await addCatalogEntry(clients.owner, "action", "other:report:read"), 422, "VALIDATION_ERROR");
    expectProblem(await addCatalogEntry(clients.owner, "action", "ntscout:*:read"), 422, "VALIDATION_ERROR");
    const entries = (await clients.alice.get("/api/v1/services/ntscout/catalog")).body as {
      items: { id: string; identifier: string }[];
    };
    const write = entries.items.find(entry => entry.identifier === "ntscout:report:write");
    const update = await clients.owner.patch(`/api/v1/catalog-entries/${write?.id}`, { status: "inactive" });
    expect(update.body).toMatchObject({ status: "inactive" });
    expectProblem(
      await clients.serviceOwner.patch(`/api/v1/catalog-entries/${write?.id}`, { description: "x" }),
      403,
      "FORBIDDEN"
    );
    expectProblem(
      await clients.owner.patch(`/api/v1/catalog-entries/${crypto.randomUUID()}`, { status: "active" }),
      404,
      "NOT_FOUND"
    );
    // An inactive entry can no longer be used by a policy.
    const policy = await createPolicy(clients.admin, "Write", {
      version: "2026-01-01",
      statements: [{ effect: "Allow", actions: ["ntscout:report:write"], resources: ["ntscout:report:*"] }],
    });
    expectProblem(policy, 422, "POLICY_INVALID");
  });
});

describe("service grants", () => {
  test("Org:admin creates, deactivates, reactivates and revokes a grant; revocation is terminal and idempotent", async () => {
    const { clients, people, acme } = world;
    const url = `/api/v1/organizations/${acme.id}/service-grants`;
    expectProblem(await clients.alice.post(url, { service: "ntscout", userId: people.bob.id }), 403, "FORBIDDEN");
    expectProblem(
      await clients.admin.post(url, { service: "ntscout", userId: people.globexOwner.id }),
      422,
      "PRINCIPAL_INVALID"
    );
    expectProblem(await clients.admin.post(url, { service: "unknown", userId: people.bob.id }), 404, "NOT_FOUND");
    const created = await clients.admin.post(url, { service: "ntscout", userId: people.bob.id });
    expect(created.status).toBe(201);
    const grant = created.body as { id: string };
    expect(created.body).toMatchObject({ status: "active", user: { userId: people.bob.id, name: "Bob Member" } });
    expectProblem(
      await clients.admin.post(url, { service: "ntscout", userId: people.bob.id }),
      409,
      "SERVICE_GRANT_EXISTS"
    );

    const list = await clients.admin.get(`${url}?userId=${people.bob.id}`);
    expect(Value.Check(ServiceGrantPageSchema, list.body)).toBe(true);
    expect((list.body as { items: unknown[] }).items).toHaveLength(1);

    expect(
      (await clients.admin.patch(`/api/v1/service-grants/${grant.id}`, { status: "inactive" })).body
    ).toMatchObject({
      status: "inactive",
    });
    expect((await clients.admin.delete(`/api/v1/service-grants/${grant.id}`)).status).toBe(204);
    expect((await clients.admin.delete(`/api/v1/service-grants/${grant.id}`)).status).toBe(204);
    const revocations = await auditOf("service_grant.revoked");
    expect(revocations.map(event => event.metadata)).toEqual([
      { grantId: grant.id, targetUserId: people.bob.id, idempotent: false },
      { grantId: grant.id, targetUserId: people.bob.id, idempotent: true },
    ]);
    expectProblem(
      await clients.admin.patch(`/api/v1/service-grants/${grant.id}`, { status: "active" }),
      422,
      "VALIDATION_ERROR"
    );
    // A new grant after revocation is a new row; the revoked one stays in the history.
    expect((await clients.admin.post(url, { service: "ntscout", userId: people.bob.id })).status).toBe(201);
    expect((await clients.admin.get(`${url}?status=revoked`)).body).toMatchObject({ items: [{ id: grant.id }] });
  });

  test("concurrent creations of the same grant: exactly one succeeds", async () => {
    const { clients, people, acme } = world;
    const url = `/api/v1/organizations/${acme.id}/service-grants`;
    const results = await Promise.all(
      Array.from({ length: 5 }, () => clients.admin.post(url, { service: "ntscout", userId: people.alice.id }))
    );
    expect(results.map(result => result.status).toSorted()).toEqual([201, 409, 409, 409, 409]);
  });

  test("grants list pages by cursor without losing or repeating rows", async () => {
    const { clients, people, acme, db } = world;
    for (const name of ["one", "two", "three"]) {
      await db.insert(schema.services).values({ key: `svc-${name}`, name, ownerUserId: people.serviceOwner.id });
      await clients.admin.post(`/api/v1/organizations/${acme.id}/service-grants`, {
        service: `svc-${name}`,
        userId: people.alice.id,
      });
    }
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const page: { body: unknown } = await clients.admin.get(
        `/api/v1/organizations/${acme.id}/service-grants?limit=2${cursor ? `&cursor=${cursor}` : ""}`
      );
      const body = page.body as { items: { id: string }[]; nextCursor: string | null };
      seen.push(...body.items.map(item => item.id));
      cursor = body.nextCursor;
    } while (cursor);
    expect(seen).toHaveLength(3);
    expect(new Set(seen).size).toBe(3);
  });
});

describe("groups", () => {
  test("groups and their members, with unique names and active members only", async () => {
    const { clients, people, acme } = world;
    const url = `/api/v1/organizations/${acme.id}/groups`;
    const group = (await clients.admin.post(url, { name: "Auditeurs" })).body as { id: string };
    expectProblem(await clients.admin.post(url, { name: "Auditeurs" }), 409, "GROUP_NAME_TAKEN");
    expectProblem(await clients.admin.post(url, { name: "   " }), 422, "VALIDATION_ERROR");
    const put = (userId: string) =>
      clients.admin.request(`/api/v1/groups/${group.id}/members/${userId}`, { method: "PUT", json: {} });
    expect((await put(people.alice.id)).body).toMatchObject({ userId: people.alice.id, name: "Alice Member" });
    expect((await put(people.alice.id)).status).toBe(200);
    expectProblem(await put(people.globexOwner.id), 422, "PRINCIPAL_INVALID");
    const members = await clients.admin.get(`/api/v1/groups/${group.id}/members`);
    expect(Value.Check(GroupMemberPageSchema, members.body)).toBe(true);
    expect((members.body as { items: unknown[] }).items).toHaveLength(1);
    const groups = await clients.admin.get(url);
    expect(Value.Check(GroupPageSchema, groups.body)).toBe(true);
    expect(groups.body).toMatchObject({ items: [{ name: "Auditeurs", memberCount: 1 }] });
    expect((await clients.admin.patch(`/api/v1/groups/${group.id}`, { name: "Lecteurs" })).body).toMatchObject({
      name: "Lecteurs",
    });
    expect((await clients.admin.delete(`/api/v1/groups/${group.id}/members/${people.alice.id}`)).status).toBe(204);
    expect((await clients.admin.delete(`/api/v1/groups/${group.id}/members/${people.alice.id}`)).status).toBe(204);
    expect((await auditOf("iam.group.member_removed")).map(event => event.metadata.idempotent)).toEqual([false, true]);

    // Deleting a group removes its attachments (active or detached) and its members.
    const policy = (await createPolicy(clients.admin)).body as { id: string };
    const attachment = (
      await clients.admin.post(`/api/v1/policies/${policy.id}/attachments`, {
        principal: { type: "group", groupId: group.id },
      })
    ).body as { id: string };
    await clients.admin.delete(`/api/v1/attachments/${attachment.id}`);
    await clients.admin.post(`/api/v1/policies/${policy.id}/attachments`, {
      principal: { type: "group", groupId: group.id },
    });
    await put(people.bob.id);
    expect((await clients.admin.delete(`/api/v1/groups/${group.id}`)).status).toBe(204);
    expect((await auditOf("iam.group.deleted"))[0]?.metadata).toEqual({
      groupId: group.id,
      detachedPolicies: 1,
      removedMembers: 1,
    });
    expectProblem(await clients.admin.get(`/api/v1/groups/${group.id}/members`), 404, "NOT_FOUND");
  });
});

describe("NTAUTH-132 reading one group", () => {
  test("GET /groups/:groupId: Org:admin like the group list, 404 without existence leak", async () => {
    const { clients, people, acme } = world;
    const group = (await clients.admin.post(`/api/v1/organizations/${acme.id}/groups`, { name: "Auditeurs" })).body as {
      id: string;
    };
    await clients.admin.request(`/api/v1/groups/${group.id}/members/${people.alice.id}`, { method: "PUT", json: {} });

    for (const client of [clients.owner, clients.admin, clients.platformAdmin]) {
      const read = await client.get(`/api/v1/groups/${group.id}`);
      expect(read.status).toBe(200);
      expect(Value.Check(GroupSchema, read.body)).toBe(true);
      expect(read.body).toMatchObject({ id: group.id, organizationId: acme.id, name: "Auditeurs", memberCount: 1 });
    }
    // A plain member knows the organization: 403, like the list.
    expectProblem(await clients.bob.get(`/api/v1/groups/${group.id}`), 403, "FORBIDDEN");
    expectProblem(await clients.bob.get(`/api/v1/organizations/${acme.id}/groups`), 403, "FORBIDDEN");
    // Another organization's owner and an unknown group get the same answer.
    const foreign = await clients.globexOwner.get(`/api/v1/groups/${group.id}`);
    const unknown = await clients.globexOwner.get(`/api/v1/groups/${crypto.randomUUID()}`);
    expectProblem(foreign, 404, "NOT_FOUND");
    expectProblem(unknown, 404, "NOT_FOUND");
    const { requestId: _foreignId, ...foreignBody } = foreign.body as { requestId: string };
    const { requestId: _unknownId, ...unknownBody } = unknown.body as { requestId: string };
    expect(foreignBody).toEqual(unknownBody);
    expectProblem(await clients.admin.get("/api/v1/groups/not-a-uuid"), 422, "VALIDATION_ERROR");
  });
});

describe("policies, versions and attachments", () => {
  test("NTAUTH-76 creation validates against the active catalogue and reports every issue without the values", async () => {
    const { clients } = world;
    const invalid = await createPolicy(clients.admin, "Bad", {
      version: "2026-01-01",
      statements: [
        { effect: "Allow", actions: ["ntscout:report:delete"], resources: ["ntscout:report:*"] },
        { effect: "Allow", actions: ["other:report:read"], resources: ["ntscout:report:archived"] },
      ],
    });
    expectProblem(invalid, 422, "POLICY_INVALID");
    const issues = (invalid.body as { issues: { path: string; code: string }[] }).issues;
    expect(issues).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ path: "$.statements[0].actions[0]", code: "catalogue" }),
        expect.objectContaining({ path: "$.statements[1].actions[0]", code: "scope" }),
      ])
    );
    expect(JSON.stringify(issues)).not.toContain("ntscout:report:delete");
    // Structure errors are refused by the contract before any lookup.
    expectProblem(
      await createPolicy(clients.admin, "Bad", { version: "2025-01-01", statements: [] }),
      422,
      "VALIDATION_ERROR"
    );
    expectProblem(
      await clients.admin.post(`/api/v1/organizations/${world.acme.id}/policies`, {
        service: "unknown",
        name: "X",
        document: READ_DOCUMENT,
      }),
      404,
      "NOT_FOUND"
    );
  });

  test("NTAUTH-80 versions are immutable, optimistic and rolled back by a new version", async () => {
    const { clients } = world;
    const created = await createPolicy(clients.admin);
    expect(created.status).toBe(201);
    expect(Value.Check(PolicySchema, created.body)).toBe(true);
    const policy = created.body as { id: string; documentHash: string };
    expectProblem(await createPolicy(clients.admin), 409, "POLICY_NAME_TAKEN");

    const v2 = await clients.admin.post(`/api/v1/policies/${policy.id}/versions`, {
      document: DENY_DOCUMENT,
      expectedVersion: 1,
    });
    expect(v2.body).toMatchObject({ currentVersion: 2, document: DENY_DOCUMENT });
    expectProblem(
      await clients.admin.post(`/api/v1/policies/${policy.id}/versions`, {
        document: READ_DOCUMENT,
        expectedVersion: 1,
      }),
      409,
      "POLICY_VERSION_CONFLICT"
    );
    const rollback = await clients.admin.post(`/api/v1/policies/${policy.id}/rollback`, {
      targetVersion: 1,
      expectedVersion: 2,
    });
    expect(rollback.body).toMatchObject({ currentVersion: 3, documentHash: policy.documentHash });
    expectProblem(
      await clients.admin.post(`/api/v1/policies/${policy.id}/rollback`, { targetVersion: 9, expectedVersion: 3 }),
      404,
      "NOT_FOUND"
    );

    const versions = await clients.admin.get(`/api/v1/policies/${policy.id}/versions?limit=2`);
    expect(Value.Check(PolicyVersionPageSchema, versions.body)).toBe(true);
    const page = versions.body as { items: { version: number; sourceVersion: number | null }[]; nextCursor: string };
    expect(page.items.map(item => [item.version, item.sourceVersion])).toEqual([
      [3, 1],
      [2, null],
    ]);
    const last = await clients.admin.get(`/api/v1/policies/${policy.id}/versions?limit=2&cursor=${page.nextCursor}`);
    expect((last.body as { items: { version: number }[] }).items.map(item => item.version)).toEqual([1]);
    expect((await clients.admin.get(`/api/v1/policies/${policy.id}/versions/2`)).body).toMatchObject({
      version: 2,
      createdBy: { name: "Adam Admin" },
    });
    expectProblem(await clients.admin.get(`/api/v1/policies/${policy.id}/versions/7`), 404, "NOT_FOUND");
    const list = await clients.admin.get(`/api/v1/organizations/${world.acme.id}/policies?service=ntscout`);
    expect(Value.Check(PolicyPageSchema, list.body)).toBe(true);
  });

  test("NTAUTH-81 two concurrent versions on the same base: one wins, the other conflicts", async () => {
    const { clients } = world;
    const policy = (await createPolicy(clients.admin)).body as { id: string };
    const results = await Promise.all(
      [DENY_DOCUMENT, READ_DOCUMENT, DENY_DOCUMENT].map(document =>
        clients.admin.post(`/api/v1/policies/${policy.id}/versions`, { document, expectedVersion: 1 })
      )
    );
    expect(results.map(result => result.status).toSorted()).toEqual([201, 409, 409]);
    const versions = await runtime.connection.db
      .select()
      .from(schema.iamPolicyVersions)
      .where(eq(schema.iamPolicyVersions.policyId, policy.id));
    expect(versions).toHaveLength(2);
  });

  test("POST /policies/validate reports issues for any admin, never for a plain member", async () => {
    const { clients } = world;
    const draft = { service: "ntscout", document: { version: "2026-01-01", statements: [{ effect: "Maybe" }] } };
    const result = await clients.admin.post("/api/v1/policies/validate", draft);
    expect(result.status).toBe(200);
    expect(result.body).toMatchObject({ valid: false });
    expect(
      (await clients.admin.post("/api/v1/policies/validate", { service: "ntscout", document: READ_DOCUMENT })).body
    ).toEqual({
      valid: true,
      issues: [],
    });
    expectProblem(await clients.alice.post("/api/v1/policies/validate", draft), 403, "FORBIDDEN");
    expectProblem(
      await clients.admin.post("/api/v1/policies/validate", { ...draft, service: "unknown" }),
      404,
      "NOT_FOUND"
    );
  });

  test("attachments: one active per principal, principals of the organization only, idempotent detachment", async () => {
    const { clients, people, globex } = world;
    const policy = (await createPolicy(clients.admin)).body as { id: string };
    const url = `/api/v1/policies/${policy.id}/attachments`;
    const user = await clients.admin.post(url, { principal: { type: "user", userId: people.alice.id } });
    expect(user.body).toMatchObject({
      principal: { type: "user", userId: people.alice.id },
      principalLabel: "Alice Member",
    });
    expectProblem(
      await clients.admin.post(url, { principal: { type: "user", userId: people.alice.id } }),
      409,
      "ATTACHMENT_EXISTS"
    );
    expectProblem(
      await clients.admin.post(url, { principal: { type: "user", userId: people.globexOwner.id } }),
      422,
      "PRINCIPAL_INVALID"
    );
    const foreignGroup = (await clients.globexOwner.post(`/api/v1/organizations/${globex.id}/groups`, { name: "G" }))
      .body as {
      id: string;
    };
    expectProblem(
      await clients.admin.post(url, { principal: { type: "group", groupId: foreignGroup.id } }),
      422,
      "PRINCIPAL_INVALID"
    );
    expect((await clients.admin.post(url, { principal: { type: "role", role: "admin" } })).body).toMatchObject({
      principalLabel: "admin",
    });
    const list = await clients.admin.get(url);
    expect(Value.Check(AttachmentPageSchema, list.body)).toBe(true);
    expect((list.body as { items: unknown[] }).items).toHaveLength(2);
    expect((await clients.admin.get(`/api/v1/policies/${policy.id}`)).body).toMatchObject({ attachmentCount: 2 });

    const attachmentId = (user.body as { id: string }).id;
    expect((await clients.admin.delete(`/api/v1/attachments/${attachmentId}`)).status).toBe(204);
    expect((await clients.admin.delete(`/api/v1/attachments/${attachmentId}`)).status).toBe(204);
    expect((await auditOf("iam.policy.detached")).map(event => event.metadata.idempotent)).toEqual([false, true]);
    // Detached, the same principal can be attached again.
    expect((await clients.admin.post(url, { principal: { type: "user", userId: people.alice.id } })).status).toBe(201);
  });
});

describe("audit", () => {
  test("SEC-27 every IAM mutation records one success event with the server request ID, refusals one denied event", async () => {
    const { clients, people, acme } = world;
    const created = await clients.admin.post(`/api/v1/organizations/${acme.id}/service-grants`, {
      service: "ntscout",
      userId: people.alice.id,
    });
    const [event] = await auditOf("service_grant.created");
    expect(event).toMatchObject({
      outcome: "success",
      actorUserId: people.admin.id,
      organizationId: acme.id,
      service: "ntscout",
      requestId: created.headers.get("x-request-id"),
      resourceType: "service_grant",
    });
    const refused = await clients.alice.post(`/api/v1/organizations/${acme.id}/groups`, { name: "X" });
    expectProblem(refused, 403, "FORBIDDEN");
    const denied = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(and(eq(schema.auditEvents.action, "iam.group.created"), eq(schema.auditEvents.outcome, "denied")));
    expect(denied).toHaveLength(1);
    expect(denied[0]).toMatchObject({
      actorUserId: people.alice.id,
      organizationId: acme.id,
      requestId: refused.headers.get("x-request-id"),
      metadata: { errorCode: "FORBIDDEN" },
    });
    // Nothing of the policy document reaches the audit: its hash only.
    await createPolicy(clients.admin, "Secret name");
    const policyEvents = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(like(schema.auditEvents.action, "iam.policy.%"));
    expect(policyEvents).toHaveLength(1);
    expect(JSON.stringify(policyEvents)).not.toContain("ntscout:report:read");
    expect(JSON.stringify(policyEvents)).not.toContain("Secret name");
  });

  test("SEC-26 platform admin routes need an elevation; Org:admin routes accept an elevated platform admin", async () => {
    const { clients, acme, people, db } = world;
    await db
      .update(schema.session)
      .set({ mfaVerifiedUntil: null })
      .where(eq(schema.session.userId, people.platformAdmin.id));
    const body = { key: "ntmetrics", name: "NTMetrics", ownerUserId: people.serviceOwner.id };
    expectProblem(await clients.platformAdmin.post("/api/v1/services", body), 403, "MFA_CHALLENGE_REQUIRED");
    expectProblem(
      await clients.platformAdmin.get(`/api/v1/organizations/${acme.id}/policies`),
      403,
      "MFA_CHALLENGE_REQUIRED"
    );
    await db
      .update(schema.session)
      .set({ mfaVerifiedUntil: new Date(Date.now() + 60_000) })
      .where(eq(schema.session.userId, people.platformAdmin.id));
    expect((await clients.platformAdmin.get(`/api/v1/organizations/${acme.id}/policies`)).status).toBe(200);
  });
});
