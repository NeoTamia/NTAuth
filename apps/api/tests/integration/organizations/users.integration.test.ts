// oxlint-disable eslint/no-await-in-loop -- route tables are walked one request at a time.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { deleteUser, revokePlatformRole, setUserStatus } from "@neotamia/ntauth-database/repositories/users";
import {
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestOrganization,
  insertTestUser,
  resetDatabase,
} from "@neotamia/ntauth-database/test-support";
import { createTestClock, MINUTE, SECOND } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import { browser, createUserWithPassword, signIn } from "../../support/runtime";
import {
  auditRows,
  createL2Runtime,
  membershipOf,
  platformAdmin,
  recordingMemberIamRevoker,
  signedInUser,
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

async function oauthFixtures(userId: string, organizationId: string | null = null) {
  await db
    .insert(schema.oauthClient)
    .values({ id: "c1", clientId: "client-1", redirectUris: ["https://rp.test/cb"] })
    .onConflictDoNothing();
  await db.insert(schema.oauthRefreshToken).values({
    id: `r-${userId}`,
    token: `hash-${userId}`,
    clientId: "client-1",
    userId,
    referenceId: organizationId,
    scopes: ["openid"],
    expiresAt: new Date(clock.now().getTime() + 86_400_000),
  });
}

describe("SEC-26 platform user routes", () => {
  test("SEC-26 every user route answers 428 without enrollment, 403 without or after the elevation", async () => {
    const target = await insertTestUser(db);
    const routes: [string, string, unknown?][] = [
      ["GET", "/api/v1/users"],
      ["GET", `/api/v1/users/${target.id}`],
      ["PATCH", `/api/v1/users/${target.id}/status`, { status: "suspended" }],
      ["DELETE", `/api/v1/users/${target.id}`],
      ["POST", `/api/v1/users/${target.id}/sessions/revoke`, {}],
      ["PUT", `/api/v1/users/${target.id}/platform-roles/platform_admin`, {}],
      ["DELETE", `/api/v1/users/${target.id}/platform-roles/platform_admin`],
    ];
    const unenrolled = await createUserWithPassword(runtime);
    await grantTestPlatformAdmin(db, unenrolled.id);
    const unenrolledClient = await signIn(runtime, unenrolled);
    const admin = await platformAdmin(runtime, clock, { elevated: false });
    const member = await signedInUser(runtime);
    for (const [method, path, json] of routes) {
      const init = { method, ...(json === undefined ? {} : { json }) };
      expect([path, (await unenrolledClient.request(path, init)).problem?.code]).toEqual([
        path,
        "MFA_ENROLLMENT_REQUIRED",
      ]);
      expect([path, (await admin.client.request(path, init)).problem?.code]).toEqual([path, "MFA_CHALLENGE_REQUIRED"]);
      expect([path, (await member.client.request(path, init)).problem?.code]).toEqual([path, "FORBIDDEN"]);
      expect([path, (await browser(runtime).request(path, init)).problem?.code]).toEqual([
        path,
        "AUTHENTICATION_REQUIRED",
      ]);
    }
    const elevated = await platformAdmin(runtime, clock);
    expect((await elevated.client.get("/api/v1/users")).status).toBe(200);
    clock.advance(10 * MINUTE + SECOND);
    expect((await elevated.client.get("/api/v1/users")).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
  });
});

describe("P8 lifecycle and SEC-24", () => {
  test("SEC-24 suspension revokes sessions and refresh families in one step, sign-in is refused, reactivation allows a new one", async () => {
    const admin = await platformAdmin(runtime, clock);
    const alice = await signedInUser(runtime);
    await oauthFixtures(alice.id);

    const suspended = await admin.client.patch<{ status: string; activeSessionCount: number }>(
      `/api/v1/users/${alice.id}/status`,
      { status: "suspended" }
    );
    expect(suspended.status).toBe(200);
    expect(suspended.body).toMatchObject({ status: "suspended", activeSessionCount: 0 });
    expect((await alice.client.get("/api/auth/get-session")).body).toBeNull();
    const [refresh] = await db.select().from(schema.oauthRefreshToken);
    expect(refresh?.revoked).not.toBeNull();
    expect(
      (await browser(runtime).post("/api/auth/sign-in/email", { email: alice.email, password: alice.password })).status
    ).toBe(401);
    const [event] = await auditRows(runtime, "user.status_changed");
    expect(event?.metadata).toEqual({
      targetUserId: alice.id,
      from: "active",
      to: "suspended",
      revokedSessions: 1,
      revokedRefreshTokens: 1,
    });

    expect((await admin.client.patch(`/api/v1/users/${alice.id}/status`, { status: "suspended" })).problem?.code).toBe(
      "USER_TRANSITION_INVALID"
    );
    expect((await admin.client.patch(`/api/v1/users/${alice.id}/status`, { status: "active" })).status).toBe(200);
    expect(
      (await browser(runtime).post("/api/auth/sign-in/email", { email: alice.email, password: alice.password })).status
    ).toBe(200);
    const [stillRevoked] = await db.select().from(schema.oauthRefreshToken);
    expect(stillRevoked?.revoked).not.toBeNull();
  });

  test("deactivation is reversible; an administrator never changes their own status", async () => {
    const admin = await platformAdmin(runtime, clock);
    const bob = await signedInUser(runtime);
    expect((await admin.client.patch(`/api/v1/users/${bob.id}/status`, { status: "deactivated" })).status).toBe(200);
    expect((await admin.client.patch(`/api/v1/users/${bob.id}/status`, { status: "active" })).status).toBe(200);
    const self = await admin.client.patch(`/api/v1/users/${admin.id}/status`, { status: "suspended" });
    expect(self.problem?.code).toBe("SELF_MODIFICATION_FORBIDDEN");
    const [denied] = await auditRows(runtime, "user.status_changed").then(rows =>
      rows.filter(row => row.outcome === "denied")
    );
    expect(denied?.metadata).toMatchObject({ reason: "SELF_MODIFICATION_FORBIDDEN" });
  });

  test("P8 deletion anonymizes the account and keeps the row; deleting again is a transition error", async () => {
    const admin = await platformAdmin(runtime, clock);
    const carol = await signedInUser(runtime);
    await grantTestPlatformAdmin(db, carol.id);
    expect((await admin.client.delete(`/api/v1/users/${carol.id}`)).status).toBe(204);

    const [row] = await db.select().from(schema.user).where(eq(schema.user.id, carol.id));
    expect(row).toMatchObject({
      email: `deleted+${carol.id.toLowerCase()}@invalid`,
      name: "",
      status: "deleted",
      emailVerified: false,
    });
    expect(row?.deletedAt).not.toBeNull();
    expect(await db.select().from(schema.account).where(eq(schema.account.userId, carol.id))).toHaveLength(0);
    expect(await db.select().from(schema.session).where(eq(schema.session.userId, carol.id))).toHaveLength(0);
    expect(
      await db.select().from(schema.platformRoleAssignments).where(eq(schema.platformRoleAssignments.userId, carol.id))
    ).toHaveLength(0);
    expect(
      (await browser(runtime).post("/api/auth/sign-in/email", { email: carol.email, password: carol.password })).status
    ).toBe(401);
    expect((await admin.client.delete(`/api/v1/users/${carol.id}`)).problem?.code).toBe("USER_TRANSITION_INVALID");
    expect((await admin.client.patch(`/api/v1/users/${carol.id}/status`, { status: "active" })).problem?.code).toBe(
      "USER_TRANSITION_INVALID"
    );
  });

  test("P8 deletion removes every membership with lot L3's revocation in the same transaction", async () => {
    const actor = await insertTestUser(db);
    const dave = await insertTestUser(db);
    const acme = await insertTestOrganization(db);
    const beta = await insertTestOrganization(db);
    await insertTestMembership(db, { organizationId: acme.id, userId: dave.id, role: "owner" });
    await insertTestMembership(db, { organizationId: beta.id, userId: dave.id, role: "member", status: "suspended" });
    const iam = recordingMemberIamRevoker();
    const result = await deleteUser(
      db,
      { actor: { userId: actor.id, requestId: crypto.randomUUID() }, userId: dave.id, now: clock.now() },
      { revokeMemberIamState: iam.revoke }
    );
    expect(iam.calls.map(call => call.organizationId).toSorted()).toEqual([acme.id, beta.id].toSorted());
    expect(result.invalidations).toHaveLength(2);
    expect(await membershipOf(runtime, acme.id, dave.id)).toMatchObject({ status: "removed" });
    expect(await membershipOf(runtime, beta.id, dave.id)).toMatchObject({ status: "removed" });
  });

  test("global session revocation by an administrator", async () => {
    const admin = await platformAdmin(runtime, clock);
    const erin = await signedInUser(runtime);
    await signIn(runtime, erin);
    await oauthFixtures(erin.id);
    const response = await admin.client.post(`/api/v1/users/${erin.id}/sessions/revoke`, {});
    expect(response.status).toBe(200);
    expect(response.body).toEqual({ revokedSessions: 2, revokedRefreshTokens: 1 });
    expect((await erin.client.get("/api/auth/get-session")).body).toBeNull();
    expect((await auditRows(runtime, "user.sessions_revoked"))[0]?.metadata).toMatchObject({ count: 2 });
  });
});

describe("platform roles", () => {
  test("grant is idempotent; revoking oneself or the last active administrator is refused", async () => {
    const admin = await platformAdmin(runtime, clock);
    const frank = await signedInUser(runtime);
    const grantPath = `/api/v1/users/${frank.id}/platform-roles/platform_admin`;
    expect((await admin.client.request(grantPath, { method: "PUT", json: {} })).status).toBe(204);
    expect((await admin.client.request(grantPath, { method: "PUT", json: {} })).status).toBe(204);
    expect(await auditRows(runtime, "platform_role.granted")).toHaveLength(1);

    const self = await admin.client.delete(`/api/v1/users/${admin.id}/platform-roles/platform_admin`);
    expect(self.problem?.code).toBe("SELF_MODIFICATION_FORBIDDEN");
    expect((await admin.client.delete(grantPath)).status).toBe(204);
    expect((await admin.client.delete(grantPath)).status).toBe(204);
    expect(
      await auditRows(runtime, "platform_role.revoked").then(rows => rows.filter(row => row.outcome === "success"))
    ).toHaveLength(1);

    // Only the actor remains: suspending another administrator is fine, but not the last active one.
    const gina = await signedInUser(runtime);
    await grantTestPlatformAdmin(db, gina.id);
    await db.update(schema.user).set({ status: "suspended" }).where(eq(schema.user.id, admin.id));
    const other = await platformAdmin(runtime, clock);
    expect((await other.client.patch(`/api/v1/users/${gina.id}/status`, { status: "suspended" })).status).toBe(200);
  });

  test("LAST_PLATFORM_ADMIN_REQUIRED protects the last active administrator, also against concurrent demotions", async () => {
    const operator = await insertTestUser(db);
    const actor = { userId: operator.id, requestId: crypto.randomUUID() };
    const alpha = await insertTestUser(db);
    const beta = await insertTestUser(db, { status: "suspended" });
    await grantTestPlatformAdmin(db, alpha.id);
    await grantTestPlatformAdmin(db, beta.id);
    // beta's account is suspended: alpha is the last active administrator.
    await expect(
      setUserStatus(db, { actor, userId: alpha.id, status: "suspended", now: clock.now() })
    ).rejects.toMatchObject({
      code: "LAST_PLATFORM_ADMIN_REQUIRED",
    });
    await expect(revokePlatformRole(db, { actor, userId: alpha.id, role: "platform_admin" })).rejects.toMatchObject({
      code: "LAST_PLATFORM_ADMIN_REQUIRED",
    });
    await expect(deleteUser(db, { actor, userId: alpha.id, now: clock.now() })).rejects.toMatchObject({
      code: "LAST_PLATFORM_ADMIN_REQUIRED",
    });

    await db.update(schema.user).set({ status: "active" }).where(eq(schema.user.id, beta.id));
    const results = await Promise.allSettled([
      revokePlatformRole(db, { actor, userId: alpha.id, role: "platform_admin" }),
      revokePlatformRole(db, { actor, userId: beta.id, role: "platform_admin" }),
    ]);
    expect(results.map(result => result.status).toSorted()).toEqual(["fulfilled", "rejected"]);
    expect(await db.select().from(schema.platformRoleAssignments)).toHaveLength(1);
  });

  test("user listing filters by platform role and pages by creation date", async () => {
    const admin = await platformAdmin(runtime, clock);
    for (let index = 0; index < 4; index += 1) await insertTestUser(db);
    const ids: string[] = [];
    let cursor: string | null = null;
    do {
      const path: string = `/api/v1/users?limit=2${cursor ? `&cursor=${cursor}` : ""}`;
      const page = await admin.client.get<{ items: { id: string }[]; nextCursor: string | null }>(path);
      ids.push(...page.body.items.map(item => item.id));
      cursor = page.body.nextCursor;
    } while (cursor);
    expect(new Set(ids).size).toBe(5);
    const admins = await admin.client.get<{ items: { id: string; platformRoles: string[]; mfaState: string }[] }>(
      "/api/v1/users?platformRole=platform_admin"
    );
    expect(admins.body.items).toEqual([
      expect.objectContaining({ id: admin.id, platformRoles: ["platform_admin"], mfaState: "verified" }),
    ]);
    const detail = await admin.client.get<{ memberships: unknown[]; activeSessionCount: number }>(
      `/api/v1/users/${admin.id}`
    );
    expect(detail.body).toMatchObject({ memberships: [], activeSessionCount: 1 });
  });
});
