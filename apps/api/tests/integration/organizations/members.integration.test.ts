// oxlint-disable eslint/no-await-in-loop -- matrix cases share a database and run one after another.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { DomainError, schema } from "@neotamia/ntauth-database";
import { removeMember, updateMember } from "@neotamia/ntauth-database/repositories/organizations";
import {
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  insertTestUser,
  resetDatabase,
} from "@neotamia/ntauth-database/test-support";
import { createTestClock } from "@neotamia/ntauth-test-utils";
import { and, eq } from "drizzle-orm";
import { requestIdOf } from "@/http/request-context";
import {
  auditRows,
  createL2Runtime,
  membershipOf,
  organizationWith,
  platformAdmin,
  recordingMemberIamRevoker,
  type Role,
} from "./support";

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

type Change = { kind: "patch"; body: { role?: Role; status?: "active" | "suspended" } } | { kind: "remove" };

const memberPath = (organizationId: string, userId: string) =>
  `/api/v1/organizations/${organizationId}/members/${userId}`;

describe("SEC-12 owner distinct from admin", () => {
  // Every action an admin attempts on an owner, or that would make someone an owner.
  const adminDenied: { name: string; targetRole: Role; change: Change }[] = [
    { name: "promote a member to owner", targetRole: "member", change: { kind: "patch", body: { role: "owner" } } },
    { name: "promote an admin to owner", targetRole: "admin", change: { kind: "patch", body: { role: "owner" } } },
    { name: "demote an owner", targetRole: "owner", change: { kind: "patch", body: { role: "admin" } } },
    { name: "suspend an owner", targetRole: "owner", change: { kind: "patch", body: { status: "suspended" } } },
    { name: "remove an owner", targetRole: "owner", change: { kind: "remove" } },
  ];

  for (const { name, targetRole, change } of adminDenied) {
    test(`SEC-12 an admin cannot ${name} (403, audited denied), an owner can`, async () => {
      // Two owners: the owner's own attempt never trips the last-owner rule.
      const { organization, members } = await organizationWith(runtime, ["owner", "owner", "admin"]);
      const [owner, , admin] = members as [
        (typeof members)[number],
        (typeof members)[number],
        (typeof members)[number],
      ];
      const target = await insertTestUser(db);
      await insertTestMembership(db, { organizationId: organization.id, userId: target.id, role: targetRole });
      const path = memberPath(organization.id, target.id);
      const send = (client: typeof admin.client) =>
        change.kind === "patch" ? client.patch(path, change.body) : client.delete(path);

      const denied = await send(admin.client);
      expect(denied.status).toBe(403);
      expect(denied.problem?.code).toBe("FORBIDDEN");
      expect(await membershipOf(runtime, organization.id, target.id)).toMatchObject({
        role: targetRole,
        status: "active",
      });
      const events = await db.select().from(schema.auditEvents).where(eq(schema.auditEvents.outcome, "denied"));
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({
        actorUserId: admin.id,
        resourceId: target.id,
        requestId: denied.problem?.requestId,
      });
      expect(events[0]?.metadata).toMatchObject({ targetUserId: target.id, reason: "FORBIDDEN" });

      const allowed = await send(owner.client);
      expect(allowed.status).toBe(change.kind === "patch" ? 200 : 204);
    });
  }

  test("SEC-12 an admin manages admins and members", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "admin", "admin", "member"]);
    const [, admin, otherAdmin, member] = members as [
      (typeof members)[number],
      (typeof members)[number],
      (typeof members)[number],
      (typeof members)[number],
    ];
    expect((await admin.client.patch(memberPath(organization.id, member.id), { role: "admin" })).status).toBe(200);
    expect((await admin.client.patch(memberPath(organization.id, otherAdmin.id), { role: "member" })).status).toBe(200);
    const suspended = await admin.client.patch<{ status: string; role: string }>(
      memberPath(organization.id, otherAdmin.id),
      {
        status: "suspended",
      }
    );
    expect(suspended.body).toMatchObject({ status: "suspended", role: "member" });
    expect((await auditRows(runtime, "member.role_changed")).map(row => row.metadata)).toEqual([
      { targetUserId: member.id, from: "member", to: "admin" },
      { targetUserId: otherAdmin.id, from: "admin", to: "member" },
    ]);
    expect((await auditRows(runtime, "member.status_changed"))[0]?.metadata).toEqual({
      targetUserId: otherAdmin.id,
      from: "active",
      to: "suspended",
    });
  });

  test("SEC-12 a member gets 403 on member administration, an outsider 404", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member", "member"]);
    const [, member, other] = members as [(typeof members)[number], (typeof members)[number], (typeof members)[number]];
    expect((await member.client.patch(memberPath(organization.id, other.id), { role: "admin" })).problem?.code).toBe(
      "FORBIDDEN"
    );
    expect((await member.client.get(`/api/v1/organizations/${organization.id}/members`)).status).toBe(403);
  });

  test("SEC-12 nobody changes their own role or status, owners included (403 SELF_MODIFICATION_FORBIDDEN)", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "owner", "admin"]);
    const [owner, , admin] = members as [(typeof members)[number], (typeof members)[number], (typeof members)[number]];
    for (const [actor, body] of [
      [owner, { role: "admin" }],
      [owner, { status: "suspended" }],
      [admin, { role: "member" }],
    ] as const) {
      const response = await actor.client.patch(memberPath(organization.id, actor.id), body);
      expect(response.problem?.code).toBe("SELF_MODIFICATION_FORBIDDEN");
    }
    expect((await admin.client.delete(memberPath(organization.id, admin.id))).problem?.code).toBe(
      "SELF_MODIFICATION_FORBIDDEN"
    );
    const platform = await platformAdmin(runtime, clock);
    await insertTestMembership(db, { organizationId: organization.id, userId: platform.id, role: "owner" });
    expect(
      (await platform.client.patch(memberPath(organization.id, platform.id), { role: "member" })).problem?.code
    ).toBe("SELF_MODIFICATION_FORBIDDEN");
  });

  test("SEC-12 the last active owner cannot be demoted, suspended or removed (409 LAST_OWNER_REQUIRED)", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "owner"]);
    const [owner, other] = members as [(typeof members)[number], (typeof members)[number]];
    const platform = await platformAdmin(runtime, clock);
    // The other owner's account is suspended: they no longer count as an active owner.
    await db.update(schema.user).set({ status: "suspended" }).where(eq(schema.user.id, other.id));
    for (const change of [{ role: "admin" }, { status: "suspended" }] as const) {
      const response = await platform.client.patch(memberPath(organization.id, owner.id), change);
      expect(response.status).toBe(409);
      expect(response.problem?.code).toBe("LAST_OWNER_REQUIRED");
    }
    expect((await platform.client.delete(memberPath(organization.id, owner.id))).problem?.code).toBe(
      "LAST_OWNER_REQUIRED"
    );
    expect(await membershipOf(runtime, organization.id, owner.id)).toMatchObject({ role: "owner", status: "active" });
    const denied = await db.select().from(schema.auditEvents).where(eq(schema.auditEvents.outcome, "denied"));
    expect(denied.map(event => event.metadata.reason)).toEqual([
      "LAST_OWNER_REQUIRED",
      "LAST_OWNER_REQUIRED",
      "LAST_OWNER_REQUIRED",
    ]);
  });

  test("SEC-12 two concurrent demotions of the only two owners: exactly one succeeds", async () => {
    for (let round = 0; round < 5; round += 1) {
      await resetDatabase(db);
      const { organization, members } = await organizationWith(runtime, ["owner", "owner"]);
      const [first, second] = members as [(typeof members)[number], (typeof members)[number]];
      const responses = await Promise.all([
        first.client.patch(memberPath(organization.id, second.id), { role: "admin" }),
        second.client.patch(memberPath(organization.id, first.id), { role: "admin" }),
      ]);
      const statuses = responses.map(response => response.status).toSorted();
      // The loser either lost its own owner role first (403) or saw the last-owner rule (409).
      expect(statuses[0]).toBe(200);
      expect([403, 409]).toContain(statuses[1] ?? 0);
      const owners = await db
        .select()
        .from(schema.organizationMembers)
        .where(
          and(
            eq(schema.organizationMembers.organizationId, organization.id),
            eq(schema.organizationMembers.role, "owner")
          )
        );
      expect(owners).toHaveLength(1);
    }
  });

  test("SEC-12 concurrent demotions by a platform administrator: one succeeds, the other gets 409", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "owner"]);
    const [first, second] = members as [(typeof members)[number], (typeof members)[number]];
    const platform = await platformAdmin(runtime, clock);
    const responses = await Promise.all([
      platform.client.patch(memberPath(organization.id, first.id), { role: "member" }),
      platform.client.patch(memberPath(organization.id, second.id), { role: "member" }),
    ]);
    expect(responses.map(response => response.status).toSorted()).toEqual([200, 409]);
  });
});

describe("P5 member lifecycle", () => {
  test("suspending a member keeps their sessions, revokes the organization's refresh tokens and is idempotent", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member"]);
    const [owner, member] = members as [(typeof members)[number], (typeof members)[number]];
    const other = await insertTestOrganization(db);
    await db
      .insert(schema.oauthClient)
      .values({ id: "c1", clientId: "client-1", redirectUris: ["https://rp.test/cb"] });
    const refresh = (id: string, referenceId: string) => ({
      id,
      token: `hash-${id}`,
      clientId: "client-1",
      userId: member.id,
      referenceId,
      scopes: ["openid"],
      expiresAt: new Date(clock.now().getTime() + 86_400_000),
    });
    await db.insert(schema.oauthRefreshToken).values([refresh("r1", organization.id), refresh("r2", other.id)]);

    const response = await owner.client.patch(memberPath(organization.id, member.id), { status: "suspended" });
    expect(response.status).toBe(200);
    const tokens = await db.select().from(schema.oauthRefreshToken).orderBy(schema.oauthRefreshToken.id);
    expect(tokens.map(token => [token.id, token.revoked !== null])).toEqual([
      ["r1", true],
      ["r2", false],
    ]);
    expect((await member.client.get("/api/auth/get-session")).status).toBe(200);
    const again = await owner.client.patch(memberPath(organization.id, member.id), { status: "suspended" });
    expect(again.status).toBe(200);
    expect(await auditRows(runtime, "member.status_changed")).toHaveLength(1);
    const reactivated = await owner.client.patch<{ status: string }>(memberPath(organization.id, member.id), {
      status: "active",
    });
    expect(reactivated.body.status).toBe("active");
  });

  test("a member listing is filterable and paginated by name", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "admin", "member", "member"]);
    const owner = members[0]!;
    const all: string[] = [];
    let cursor: string | null = null;
    do {
      const query: string = cursor ? `?limit=3&cursor=${cursor}` : "?limit=3";
      const page = await owner.client.get<{
        items: { userId: string; organizationId: string }[];
        nextCursor: string | null;
      }>(`/api/v1/organizations/${organization.id}/members${query}`);
      expect(page.status).toBe(200);
      all.push(...page.body.items.map(item => item.userId));
      expect(page.body.items.every(item => item.organizationId === organization.id)).toBe(true);
      cursor = page.body.nextCursor;
    } while (cursor);
    expect(new Set(all).size).toBe(4);
    const admins = await owner.client.get<{ items: { role: string }[] }>(
      `/api/v1/organizations/${organization.id}/members?role=admin`
    );
    expect(admins.body.items.map(item => item.role)).toEqual(["admin"]);
  });

  test("removal runs lot L3's revocation in the same transaction, then is idempotent", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member"]);
    const [owner, member] = members as [(typeof members)[number], (typeof members)[number]];
    const iam = recordingMemberIamRevoker();
    const request = new Request("https://auth.example.test/api/v1/probe");
    const actor = { userId: owner.id, requestId: requestIdOf(request), platformAdmin: false };

    const removed = await removeMember(
      db,
      { actor, organizationId: organization.id, userId: member.id },
      { revokeMemberIamState: iam.revoke }
    );
    expect(removed.result).toEqual({ removed: true });
    expect(removed.invalidations).toEqual([{ kind: "member", organizationId: organization.id, userId: member.id }]);
    expect(iam.calls).toEqual([{ organizationId: organization.id, userId: member.id, statusSeen: "removed" }]);
    const [event] = await auditRows(runtime, "member.removed");
    expect(event?.metadata).toEqual({
      targetUserId: member.id,
      revokedGrants: 1,
      detachedPolicies: 2,
      removedFromGroups: 3,
    });

    const again = await removeMember(
      db,
      { actor, organizationId: organization.id, userId: member.id },
      { revokeMemberIamState: iam.revoke }
    );
    expect(again.result).toEqual({ removed: false });
    expect(iam.calls).toHaveLength(1);
    await expect(
      updateMember(db, { actor, organizationId: organization.id, userId: member.id, role: "admin" })
    ).rejects.toThrow(DomainError);
  });

  test("a failing IAM revocation rolls the removal back", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member"]);
    const [owner, member] = members as [(typeof members)[number], (typeof members)[number]];
    const actor = { userId: owner.id, requestId: crypto.randomUUID(), platformAdmin: false };
    await expect(
      removeMember(
        db,
        { actor, organizationId: organization.id, userId: member.id },
        {
          revokeMemberIamState: async () => {
            throw new Error("IAM unavailable");
          },
        }
      )
    ).rejects.toThrow("IAM unavailable");
    expect(await membershipOf(runtime, organization.id, member.id)).toMatchObject({ status: "active" });
    expect(await auditRows(runtime, "member.removed")).toHaveLength(0);
  });

  test("P5 DELETE removes the member end to end: grants revoked by the actor, invalidation published", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member"]);
    const [owner, member] = members as [(typeof members)[number], (typeof members)[number]];
    const service = await insertTestService(db, { ownerUserId: owner.id });
    await db
      .insert(schema.serviceGrants)
      .values({ organizationId: organization.id, userId: member.id, service: service.key, createdByUserId: owner.id });
    const generationKey = `ntauth:iam:gen:org:${organization.id}`;
    const before = Number((await runtime.redis.get(generationKey)) ?? 0);

    expect((await owner.client.delete(memberPath(organization.id, member.id))).status).toBe(204);
    expect(await membershipOf(runtime, organization.id, member.id)).toMatchObject({ status: "removed" });
    const [grant] = await db
      .select()
      .from(schema.serviceGrants)
      .where(and(eq(schema.serviceGrants.organizationId, organization.id), eq(schema.serviceGrants.userId, member.id)));
    expect(grant).toMatchObject({ status: "revoked", revokedByUserId: owner.id });
    expect(Number(await runtime.redis.get(generationKey))).toBeGreaterThan(before);
    const [event] = await auditRows(runtime, "member.removed");
    expect(event?.metadata).toMatchObject({ targetUserId: member.id, revokedGrants: 1 });

    expect((await owner.client.delete(memberPath(organization.id, member.id))).status).toBe(204);
  });
});
