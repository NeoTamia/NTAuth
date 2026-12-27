// oxlint-disable eslint/no-await-in-loop -- matrix cases run one after another so each reads its own audit rows.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import type { ApiProblem } from "@neotamia/ntauth-contracts";
import { schema } from "@neotamia/ntauth-database";
import { getActiveMembership, listEligibleOrganizations } from "@neotamia/ntauth-database/repositories/organizations";
import {
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  insertTestUser,
  resetDatabase,
} from "@neotamia/ntauth-database/test-support";
import { createTestClock, fixtures, MINUTE } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import { auditRows, createL2Runtime, organizationWith, platformAdmin, signedInUser } from "./support";

const clock = createTestClock(new Date());
const { runtime } = await createL2Runtime(clock);
const db = runtime.connection.db;

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(db);
  clock.set(new Date());
});

async function grant(organizationId: string, userId: string, service: string, status = "active" as const) {
  await db.insert(schema.serviceGrants).values({ organizationId, userId, service, status, createdByUserId: userId });
}

describe("frozen lookups consumed by L4", () => {
  test("getActiveMembership returns only an active member of an active organization with an active account", async () => {
    const alice = await insertTestUser(db);
    const acme = await insertTestOrganization(db, { name: "Acme", slug: "acme" });
    await insertTestMembership(db, { organizationId: acme.id, userId: alice.id, role: "admin" });

    expect(await getActiveMembership(db, alice.id, acme.id)).toEqual({
      organizationId: acme.id,
      organizationName: "Acme",
      organizationSlug: "acme",
      userId: alice.id,
      role: "admin",
    });
    expect(await getActiveMembership(db, alice.id, crypto.randomUUID())).toBeNull();
    expect(await getActiveMembership(db, alice.id, "not-a-uuid")).toBeNull();

    await db.update(schema.organizationMembers).set({ status: "suspended" });
    expect(await getActiveMembership(db, alice.id, acme.id)).toBeNull();
    await db.update(schema.organizationMembers).set({ status: "removed" });
    expect(await getActiveMembership(db, alice.id, acme.id)).toBeNull();
    await db.update(schema.organizationMembers).set({ status: "active" });
    await db.update(schema.organizations).set({ status: "suspended" });
    expect(await getActiveMembership(db, alice.id, acme.id)).toBeNull();
    await db.update(schema.organizations).set({ status: "active" });
    await db.update(schema.user).set({ status: "suspended" }).where(eq(schema.user.id, alice.id));
    expect(await getActiveMembership(db, alice.id, acme.id)).toBeNull();
  });

  test("listEligibleOrganizations needs membership, organization, grant and service all active, sorted by name", async () => {
    const alice = await insertTestUser(db);
    const service = await insertTestService(db, { key: "ntscout", ownerUserId: alice.id });
    const zeta = await insertTestOrganization(db, { name: "Zeta" });
    const acme = await insertTestOrganization(db, { name: "Acme" });
    const noGrant = await insertTestOrganization(db, { name: "Beta" });
    const suspended = await insertTestOrganization(db, { name: "Gamma", status: "suspended" });
    const inactiveGrant = await insertTestOrganization(db, { name: "Delta" });
    for (const organization of [zeta, acme, noGrant, suspended, inactiveGrant]) {
      await insertTestMembership(db, { organizationId: organization.id, userId: alice.id, role: "member" });
    }
    for (const organization of [zeta, acme, suspended]) await grant(organization.id, alice.id, service.key);
    await db.insert(schema.serviceGrants).values({
      organizationId: inactiveGrant.id,
      userId: alice.id,
      service: service.key,
      status: "inactive",
      createdByUserId: alice.id,
    });

    const eligible = await listEligibleOrganizations(db, alice.id, "ntscout");
    expect(eligible.map(organization => organization.name)).toEqual(["Acme", "Zeta"]);
    expect(eligible[0]).toEqual({ id: acme.id, name: "Acme", slug: acme.slug, role: "member" });
    expect(await listEligibleOrganizations(db, alice.id, "other")).toEqual([]);

    await db.update(schema.services).set({ status: "inactive" });
    expect(await listEligibleOrganizations(db, alice.id, "ntscout")).toEqual([]);
    await db.update(schema.services).set({ status: "active" });
    await db
      .update(schema.organizationMembers)
      .set({ status: "suspended" })
      .where(eq(schema.organizationMembers.organizationId, acme.id));
    expect((await listEligibleOrganizations(db, alice.id, "ntscout")).map(organization => organization.name)).toEqual([
      "Zeta",
    ]);
  });
});

describe("organizations", () => {
  test("a platform administrator creates an organization, audited; a taken slug answers 409", async () => {
    const admin = await platformAdmin(runtime, clock);
    const created = await admin.client.post<{ id: string; slug: string; memberCount: number; status: string }>(
      "/api/v1/organizations",
      { name: "Acme", slug: "acme" }
    );
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({ slug: "acme", memberCount: 0, status: "active" });
    const [event] = await auditRows(runtime, "organization.created");
    expect(event).toMatchObject({ outcome: "success", actorUserId: admin.id, organizationId: created.body.id });
    expect(event?.requestId).toBe(created.headers.get("x-request-id") ?? "");

    const again = await admin.client.post("/api/v1/organizations", { name: "Other", slug: "acme" });
    expect(again.status).toBe(409);
    expect(again.problem?.code).toBe("ORGANIZATION_SLUG_TAKEN");
  });

  test("SEC-26 creation needs an elevated platform administrator", async () => {
    const owner = await signedInUser(runtime);
    expect((await owner.client.post("/api/v1/organizations", { name: "Acme", slug: "acme" })).problem?.code).toBe(
      "FORBIDDEN"
    );
    const admin = await platformAdmin(runtime, clock, { elevated: false });
    expect((await admin.client.post("/api/v1/organizations", { name: "Acme", slug: "acme" })).problem?.code).toBe(
      "MFA_CHALLENGE_REQUIRED"
    );
  });

  test("the list holds every organization for an elevated administrator, administered ones otherwise", async () => {
    const { organization: acme, members } = await organizationWith(runtime, ["owner", "admin", "member"]);
    const [owner, admin, member] = members as [
      (typeof members)[number],
      (typeof members)[number],
      (typeof members)[number],
    ];
    await insertTestOrganization(db, { name: "Other" });
    const platform = await platformAdmin(runtime, clock);

    const all = await platform.client.get<{ items: { id: string }[] }>("/api/v1/organizations");
    expect(all.body.items).toHaveLength(2);
    for (const actor of [owner, admin]) {
      const own = await actor.client.get<{ items: { id: string; memberCount: number }[] }>("/api/v1/organizations");
      expect(own.body.items.map(item => item.id)).toEqual([acme.id]);
      expect(own.body.items[0]?.memberCount).toBe(3);
    }
    expect((await member.client.get<{ items: unknown[] }>("/api/v1/organizations")).body.items).toEqual([]);
  });

  test("cursor pagination walks every organization once", async () => {
    for (let index = 0; index < 5; index += 1) await insertTestOrganization(db, { name: `Org ${index}` });
    const platform = await platformAdmin(runtime, clock);
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const path: string = `/api/v1/organizations?limit=2${cursor ? `&cursor=${cursor}` : ""}`;
      const page = await platform.client.get<{ items: { name: string }[]; nextCursor: string | null }>(path);
      expect(page.status).toBe(200);
      seen.push(...page.body.items.map(item => item.name));
      cursor = page.body.nextCursor;
    } while (cursor);
    expect(seen).toEqual(["Org 0", "Org 1", "Org 2", "Org 3", "Org 4"]);
    const bad = await platform.client.get("/api/v1/organizations?cursor=garbage");
    expect(bad.problem?.code).toBe("VALIDATION_ERROR");
  });

  test("an owner renames; an admin may not; only an elevated platform administrator changes the status", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "admin"]);
    const [owner, admin] = members as [(typeof members)[number], (typeof members)[number]];
    const path = `/api/v1/organizations/${organization.id}`;

    const renamed = await owner.client.patch<{ name: string }>(path, { name: "Acme Renamed" });
    expect(renamed.status).toBe(200);
    expect(renamed.body.name).toBe("Acme Renamed");
    expect((await admin.client.patch(path, { name: "Nope" })).problem?.code).toBe("FORBIDDEN");
    expect((await owner.client.patch(path, { status: "suspended" })).problem?.code).toBe("FORBIDDEN");
    const denied = await auditRows(runtime, "organization.status_changed");
    expect(denied.map(row => [row.outcome, row.actorUserId])).toEqual([["denied", owner.id]]);

    const platform = await platformAdmin(runtime, clock);
    const suspended = await platform.client.patch<{ status: string }>(path, { status: "suspended" });
    expect(suspended.body.status).toBe("suspended");
    // A suspended organization is read-only for its own administrators.
    expect((await owner.client.patch(path, { name: "Again" })).problem?.detail).toBe("The organization is suspended");
    expect((await owner.client.get(path)).status).toBe(200);
  });

  test("SEC-29 an owner of B gets 404 on every organization route of A", async () => {
    const { organization: a, members: aMembers } = await organizationWith(runtime, ["owner", "member"]);
    const { members: bMembers } = await organizationWith(runtime, ["owner"]);
    const outsider = bMembers[0]!;
    const target = aMembers[1]!;
    const invitation = await runtime.connection.db
      .insert(schema.invitations)
      .values({
        organizationId: a.id,
        email: fixtures.email(),
        role: "member",
        tokenHash: "0".repeat(64),
        invitedByUserId: aMembers[0]!.id,
        expiresAt: new Date(clock.now().getTime() + 60 * MINUTE),
      })
      .returning({ id: schema.invitations.id });
    const invitationId = invitation[0]!.id;

    const attempts: [string, string, unknown?][] = [
      ["GET", `/api/v1/organizations/${a.id}`],
      ["PATCH", `/api/v1/organizations/${a.id}`, { name: "Taken" }],
      ["GET", `/api/v1/organizations/${a.id}/members`],
      ["PATCH", `/api/v1/organizations/${a.id}/members/${target.id}`, { role: "admin" }],
      ["DELETE", `/api/v1/organizations/${a.id}/members/${target.id}`],
      ["GET", `/api/v1/organizations/${a.id}/invitations`],
      ["POST", `/api/v1/organizations/${a.id}/invitations`, { email: fixtures.email(), role: "member" }],
      ["DELETE", `/api/v1/invitations/${invitationId}`],
      ["GET", `/api/v1/audit-events?organizationId=${a.id}`],
      ["GET", `/api/v1/audit-events/export?organizationId=${a.id}`],
    ];
    for (const [method, path, json] of attempts) {
      const response = await outsider.client.request<ApiProblem>(path, { method, ...(json ? { json } : {}) });
      expect([method, path, response.status]).toEqual([method, path, 404]);
    }
    const [unchanged] = await runtime.connection.db
      .select()
      .from(schema.organizations)
      .where(eq(schema.organizations.id, a.id));
    expect(unchanged?.name).toBe(a.name);
  });
});
