// Frozen L3 interfaces consumed by L2 and L4, and the effective-policy resolver (spec 1.3, 6.5).
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { and, eq } from "drizzle-orm";
import { withTransaction } from "@/transaction";
import {
  canonicalJson,
  createAttachment,
  createPolicy,
  createPolicyVersion,
  createServiceGrant,
  hasActiveServiceGrant,
  hashPolicyDocument,
  resolveEffectivePolicies,
  revokeMemberIamState,
} from "@/repositories/iam";
import {
  iamCatalogEntries,
  iamGroupMembers,
  iamGroups,
  iamPolicyAttachments,
  serviceGrants,
  services,
} from "@/schema/iam";
import { organizationMembers, organizations } from "@/schema/organizations";
import { user } from "@/schema/auth";
import {
  createTestDatabase,
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  insertTestUser,
  resetDatabase,
} from "@/test-support";

const { client, db } = await createTestDatabase();

afterAll(async () => {
  await client.end();
});

const read = {
  version: "2026-01-01" as const,
  statements: [{ effect: "Allow" as const, actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] }],
};

async function world() {
  const admin = await insertTestUser(db);
  const alice = await insertTestUser(db, { name: "Alice" });
  const organization = await insertTestOrganization(db);
  await insertTestMembership(db, { organizationId: organization.id, userId: admin.id, role: "admin" });
  await insertTestMembership(db, { organizationId: organization.id, userId: alice.id, role: "member" });
  await insertTestService(db, { key: "ntscout", ownerUserId: admin.id });
  await db.insert(iamCatalogEntries).values([
    { service: "ntscout", kind: "action", identifier: "ntscout:report:read", createdByUserId: admin.id },
    { service: "ntscout", kind: "resource", identifier: "ntscout:report:*", createdByUserId: admin.id },
  ]);
  const actor = { userId: admin.id, requestId: crypto.randomUUID() };
  const subject = { userId: alice.id, organizationId: organization.id, service: "ntscout" };
  return { admin, alice, organization, actor, subject };
}

beforeEach(async () => {
  await resetDatabase(db);
});

describe("hasActiveServiceGrant (consumed by L4)", () => {
  test("true only with an active grant, service, membership, organization and user", async () => {
    const { alice, organization, actor, subject } = await world();
    expect(await hasActiveServiceGrant(db, subject)).toBe(false);
    const grant = await withTransaction(db, tx =>
      createServiceGrant(tx, actor, organization.id, { service: "ntscout", userId: alice.id })
    );
    expect(await hasActiveServiceGrant(db, subject)).toBe(true);
    expect(await hasActiveServiceGrant(db, { ...subject, service: "other" })).toBe(false);
    expect(await hasActiveServiceGrant(db, { ...subject, organizationId: "not-a-uuid" })).toBe(false);

    const membership = and(
      eq(organizationMembers.organizationId, organization.id),
      eq(organizationMembers.userId, alice.id)
    );
    const cases: [() => Promise<unknown>, () => Promise<unknown>][] = [
      [
        () => db.update(serviceGrants).set({ status: "inactive" }).where(eq(serviceGrants.id, grant.id)),
        () => db.update(serviceGrants).set({ status: "active" }).where(eq(serviceGrants.id, grant.id)),
      ],
      [
        () => db.update(services).set({ status: "inactive" }).where(eq(services.key, "ntscout")),
        () => db.update(services).set({ status: "active" }).where(eq(services.key, "ntscout")),
      ],
      [
        () => db.update(organizationMembers).set({ status: "suspended" }).where(membership),
        () => db.update(organizationMembers).set({ status: "active" }).where(membership),
      ],
      [
        () => db.update(organizations).set({ status: "suspended" }).where(eq(organizations.id, organization.id)),
        () => db.update(organizations).set({ status: "active" }).where(eq(organizations.id, organization.id)),
      ],
      [
        () => db.update(user).set({ status: "suspended" }).where(eq(user.id, alice.id)),
        () => db.update(user).set({ status: "active" }).where(eq(user.id, alice.id)),
      ],
    ];
    for (const [disable, enable] of cases) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each case flips one row, checks, restores.
      await disable();
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential by design.
      expect(await hasActiveServiceGrant(db, subject)).toBe(false);
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential by design.
      await enable();
    }
    expect(await hasActiveServiceGrant(db, subject)).toBe(true);
  });
});

describe("revokeMemberIamState (consumed by L2)", () => {
  test("P5 revokes grants, detaches user attachments and leaves groups, in the caller's transaction", async () => {
    const { admin, alice, organization, actor, subject } = await world();
    await withTransaction(db, tx =>
      createServiceGrant(tx, actor, organization.id, { service: "ntscout", userId: alice.id })
    );
    const policy = await withTransaction(db, tx =>
      createPolicy(tx, actor, organization.id, { service: "ntscout", name: "Read", document: read })
    );
    await withTransaction(db, tx => createAttachment(tx, actor, policy.id, { type: "user", userId: alice.id }));
    await withTransaction(db, tx => createAttachment(tx, actor, policy.id, { type: "role", role: "member" }));
    const [group] = await db
      .insert(iamGroups)
      .values({ organizationId: organization.id, name: "G", createdByUserId: admin.id })
      .returning();
    await db
      .insert(iamGroupMembers)
      .values({ groupId: group!.id, organizationId: organization.id, userId: alice.id, addedByUserId: admin.id });

    // Rolled back with the caller: nothing changes.
    await expect(
      withTransaction(db, async tx => {
        await revokeMemberIamState(tx, organization.id, alice.id, { actorUserId: admin.id });
        throw new Error("rollback");
      })
    ).rejects.toThrow("rollback");
    expect(await hasActiveServiceGrant(db, subject)).toBe(true);

    const result = await withTransaction(db, tx =>
      revokeMemberIamState(tx, organization.id, alice.id, { actorUserId: admin.id })
    );
    expect(result).toEqual({ revokedGrants: 1, detachedPolicies: 1, removedFromGroups: 1 });
    const [grant] = await db.select().from(serviceGrants).where(eq(serviceGrants.userId, alice.id));
    expect(grant).toMatchObject({ status: "revoked", revokedByUserId: admin.id });
    const attachments = await db.select().from(iamPolicyAttachments);
    expect(attachments.filter(row => row.detachedAt === null).map(row => row.principalType)).toEqual(["role"]);
    expect(await db.$count(iamGroupMembers)).toBe(0);
    // Idempotent, and the frozen three-argument call still works.
    expect(await withTransaction(db, tx => revokeMemberIamState(tx, organization.id, alice.id))).toEqual({
      revokedGrants: 0,
      detachedPolicies: 0,
      removedFromGroups: 0,
    });
  });
});

describe("effective policy resolution", () => {
  test("ETag is stable for a snapshot and changes with every visible change", async () => {
    const { alice, organization, actor, subject } = await world();
    await withTransaction(db, tx =>
      createServiceGrant(tx, actor, organization.id, { service: "ntscout", userId: alice.id })
    );
    const policy = await withTransaction(db, tx =>
      createPolicy(tx, actor, organization.id, { service: "ntscout", name: "Read", document: read })
    );
    await withTransaction(db, tx => createAttachment(tx, actor, policy.id, { type: "role", role: "member" }));
    const first = await resolveEffectivePolicies(db, subject);
    expect(first?.etag).toMatch(/^"[0-9a-f]{64}"$/);
    expect((await resolveEffectivePolicies(db, subject))?.etag).toBe(first?.etag);

    await withTransaction(db, tx =>
      createPolicyVersion(tx, actor, policy.id, {
        document: { ...read, statements: [{ ...read.statements[0]!, sid: "Read" }] },
        expectedVersion: 1,
      })
    );
    const second = await resolveEffectivePolicies(db, subject);
    expect(second?.etag).not.toBe(first?.etag);
    await db.update(user).set({ name: "Alice Renamed" }).where(eq(user.id, alice.id));
    expect((await resolveEffectivePolicies(db, subject))?.etag).not.toBe(second?.etag);
  });

  test("the policy hash ignores key order", () => {
    const reordered = {
      statements: [{ resources: ["ntscout:report:*"], actions: ["ntscout:report:read"], effect: "Allow" }],
      version: "2026-01-01",
    };
    expect(hashPolicyDocument(reordered)).toBe(hashPolicyDocument(read));
    expect(canonicalJson({ b: 1, a: [{ d: 2, c: null }] })).toBe('{"a":[{"c":null,"d":2}],"b":1}');
  });
});
