// SEC-27: authorization refusals of the socle guards that no domain audited are recorded once as
// `authorization.denied`; a refusal a lot audits with its business action is not recorded twice.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import {
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  resetDatabase,
} from "@neotamia/ntauth-database/test-support";
import { eq } from "drizzle-orm";
import { createTestRuntime, createUserWithPassword, signIn } from "./../support/runtime";

const runtime = await createTestRuntime({ env: { RATE_LIMIT_ENABLED: "false" } });
const db = runtime.connection.db;

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(db);
});

const denied = () => db.select().from(schema.auditEvents).where(eq(schema.auditEvents.outcome, "denied"));

describe("SEC-27 authorization refusals", () => {
  test("SEC-27 a member on a platform route: one authorization.denied with the normalized route", async () => {
    const member = await createUserWithPassword(runtime);
    const client = await signIn(runtime, member);
    const response = await client.get(`/api/v1/users/${member.id}`);
    expect(response.status).toBe(403);
    const events = await denied();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      action: "authorization.denied",
      actorUserId: member.id,
      requestId: response.headers.get("x-request-id") ?? "",
    });
    expect(events[0]?.metadata).toEqual({ errorCode: "FORBIDDEN", method: "GET", route: "/api/v1/users/:userId" });
  });

  test("SEC-27 a refusal audited by its lot is not recorded again; 404 and 401 are not recorded", async () => {
    const owner = await createUserWithPassword(runtime);
    const member = await createUserWithPassword(runtime);
    const organization = await insertTestOrganization(db);
    await insertTestMembership(db, { organizationId: organization.id, userId: member.id, role: "member" });
    await insertTestService(db, { key: "ntscout", ownerUserId: owner.id });
    const client = await signIn(runtime, member);

    // Lot L3 audits its refusals with the business action.
    const grants = await client.post(`/api/v1/organizations/${organization.id}/service-grants`, {
      userId: member.id,
      service: "ntscout",
    });
    expect(grants.status).toBe(403);
    const events = await denied();
    expect(events).toHaveLength(1);
    expect(events[0]?.action).not.toBe("authorization.denied");

    const outsider = await signIn(runtime, owner);
    expect((await outsider.get(`/api/v1/organizations/${organization.id}`)).status).toBe(404);
    const anonymous = await runtime.app.handle(new Request(`https://auth.example.test/api/v1/users/${member.id}`));
    expect(anonymous.status).toBe(401);
    expect(await denied()).toHaveLength(1);
  });
});
