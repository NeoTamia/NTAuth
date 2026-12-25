// oxlint-disable eslint/no-await-in-loop -- the matrix runs one request at a time to report each failure.
// SEC-29: every IAM route addressing an organization resource answers 404 to the owner of another
// organization, changes nothing, and a plain member of the organization gets 403.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { createLogger } from "@neotamia/ntauth-observability";
import type { Runtime } from "@/runtime";
import { createTestAccessTokens } from "../../support/access-token";
import { TEST_ISSUER } from "../../support/env";
import { createTestRuntime } from "../../support/runtime";
import { DENY_DOCUMENT, READ_DOCUMENT, createIamWorld, type IamWorld } from "./world";

let runtime: Runtime;
let world: IamWorld;
let routes: { method: string; path: string; json?: unknown }[];

beforeAll(async () => {
  const tokens = await createTestAccessTokens(TEST_ISSUER);
  runtime = await createTestRuntime({
    overrides: { accessTokenVerifier: tokens.verifier, logger: createLogger("api", { minLevel: "warn" }) },
  });
  world = await createIamWorld(runtime, tokens);
  const { acme, people, clients } = world;
  const grant = (
    await clients.admin.post(`/api/v1/organizations/${acme.id}/service-grants`, {
      service: "ntscout",
      userId: people.alice.id,
    })
  ).body as { id: string };
  const group = (await clients.admin.post(`/api/v1/organizations/${acme.id}/groups`, { name: "Lecteurs" })).body as {
    id: string;
  };
  await clients.admin.request(`/api/v1/groups/${group.id}/members/${people.alice.id}`, { method: "PUT", json: {} });
  const policy = (
    await clients.admin.post(`/api/v1/organizations/${acme.id}/policies`, {
      service: "ntscout",
      name: "Lecture",
      document: READ_DOCUMENT,
    })
  ).body as { id: string };
  const attachment = (
    await clients.admin.post(`/api/v1/policies/${policy.id}/attachments`, {
      principal: { type: "group", groupId: group.id },
    })
  ).body as { id: string };

  routes = [
    { method: "GET", path: `/api/v1/organizations/${acme.id}/service-grants` },
    {
      method: "POST",
      path: `/api/v1/organizations/${acme.id}/service-grants`,
      json: { service: "ntscout", userId: people.bob.id },
    },
    { method: "PATCH", path: `/api/v1/service-grants/${grant.id}`, json: { status: "inactive" } },
    { method: "DELETE", path: `/api/v1/service-grants/${grant.id}` },
    { method: "GET", path: `/api/v1/organizations/${acme.id}/groups` },
    { method: "POST", path: `/api/v1/organizations/${acme.id}/groups`, json: { name: "Intrus" } },
    { method: "GET", path: `/api/v1/groups/${group.id}` },
    { method: "PATCH", path: `/api/v1/groups/${group.id}`, json: { name: "Intrus" } },
    { method: "DELETE", path: `/api/v1/groups/${group.id}` },
    { method: "GET", path: `/api/v1/groups/${group.id}/members` },
    { method: "PUT", path: `/api/v1/groups/${group.id}/members/${people.bob.id}`, json: {} },
    { method: "DELETE", path: `/api/v1/groups/${group.id}/members/${people.alice.id}` },
    { method: "GET", path: `/api/v1/organizations/${acme.id}/policies` },
    {
      method: "POST",
      path: `/api/v1/organizations/${acme.id}/policies`,
      json: { service: "ntscout", name: "Intrus", document: READ_DOCUMENT },
    },
    { method: "GET", path: `/api/v1/policies/${policy.id}` },
    { method: "PATCH", path: `/api/v1/policies/${policy.id}`, json: { status: "inactive" } },
    { method: "GET", path: `/api/v1/policies/${policy.id}/versions` },
    { method: "GET", path: `/api/v1/policies/${policy.id}/versions/1` },
    {
      method: "POST",
      path: `/api/v1/policies/${policy.id}/versions`,
      json: { document: DENY_DOCUMENT, expectedVersion: 1 },
    },
    { method: "POST", path: `/api/v1/policies/${policy.id}/rollback`, json: { targetVersion: 1, expectedVersion: 1 } },
    { method: "GET", path: `/api/v1/policies/${policy.id}/attachments` },
    {
      method: "POST",
      path: `/api/v1/policies/${policy.id}/attachments`,
      json: { principal: { type: "role", role: "owner" } },
    },
    { method: "DELETE", path: `/api/v1/attachments/${attachment.id}` },
    {
      method: "GET",
      path: `/api/v1/organizations/${acme.id}/members/${people.alice.id}/effective-policies?service=ntscout`,
    },
  ];
});

afterAll(async () => {
  await runtime.close();
});

async function snapshot() {
  const db = runtime.connection.db;
  return JSON.stringify(
    await Promise.all([
      db.select().from(schema.serviceGrants),
      db.select().from(schema.iamGroups),
      db.select().from(schema.iamGroupMembers),
      db.select().from(schema.iamPolicies),
      db.select().from(schema.iamPolicyVersions),
      db.select().from(schema.iamPolicyAttachments),
    ])
  );
}

describe("SEC-29 organization isolation of the IAM routes", () => {
  test("SEC-29 the owner of another organization gets 404 on every Acme resource and changes nothing", async () => {
    const before = await snapshot();
    for (const route of routes) {
      const response = await world.clients.globexOwner.request(route.path, {
        method: route.method,
        ...(route.json === undefined ? {} : { json: route.json }),
      });
      expect({ route: `${route.method} ${route.path}`, status: response.status }).toEqual({
        route: `${route.method} ${route.path}`,
        status: 404,
      });
      expect(response.problem?.code).toBe("NOT_FOUND");
    }
    expect(await snapshot()).toBe(before);
  });

  test("SEC-29 a member of the organization without an admin role gets 403 and changes nothing", async () => {
    const before = await snapshot();
    for (const route of routes) {
      const response = await world.clients.bob.request(route.path, {
        method: route.method,
        ...(route.json === undefined ? {} : { json: route.json }),
      });
      expect({ route: `${route.method} ${route.path}`, status: response.status }).toEqual({
        route: `${route.method} ${route.path}`,
        status: 403,
      });
    }
    expect(await snapshot()).toBe(before);
  });
});
