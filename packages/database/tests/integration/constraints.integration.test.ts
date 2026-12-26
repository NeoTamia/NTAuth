import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { sql } from "drizzle-orm";
import { recordAudit } from "@/audit";
import { createKeyring, generateKeyEntry } from "@/keyring";
import { assertKeyringCoversDatabase, listStoredKeyVersions } from "@/keyring-check";
import { enqueueEmail, transactWithEmail, decryptEmailPayload } from "@/outbox";
import {
  iamGroupMembers,
  iamGroups,
  iamPolicies,
  iamPolicyAttachments,
  iamPolicyVersions,
  serviceGrants,
} from "@/schema/iam";
import { auditEvents } from "@/schema/audit";
import { jobs } from "@/schema/jobs";
import { session } from "@/schema/auth";
import {
  createTestDatabase,
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  insertTestUser,
  resetDatabase,
} from "@/test-support";

const { client, db } = await createTestDatabase();
const requestId = () => crypto.randomUUID();
const keyring = createKeyring(generateKeyEntry(1));

afterAll(async () => {
  await client.end();
});

beforeEach(async () => {
  await resetDatabase(db);
});

async function pgErrorCode(work: Promise<unknown>): Promise<string | undefined> {
  try {
    await work;
    return undefined;
  } catch (error) {
    const cause = (error as { cause?: { code?: string }; code?: string }).cause ?? (error as { code?: string });
    return cause.code;
  }
}

const policyDocument = {
  version: "2026-01-01" as const,
  statements: [{ effect: "Allow" as const, actions: ["svc:report:read"], resources: ["svc:report:*"] }],
};

describe("SEC-27 audit is append-only", () => {
  test("SEC-27 updates and direct deletes are refused, the retention purge is allowed", async () => {
    const id = await recordAudit(db, {
      action: "invitation.created",
      outcome: "success",
      actor: { type: "system" },
      requestId: requestId(),
      resourceType: "invitation",
      metadata: { role: "member" },
    });
    expect(
      await pgErrorCode(
        db
          .update(auditEvents)
          .set({ outcome: "denied" })
          .where(sql`${auditEvents.id} = ${id}`)
      )
    ).toBe("55000");
    expect(await pgErrorCode(db.delete(auditEvents))).toBe("55000");
    await db.transaction(async tx => {
      await tx.execute(sql`set local ntauth.audit_purge = 'enabled'`);
      await tx.delete(auditEvents);
    });
    expect(await db.$count(auditEvents)).toBe(0);
  });

  test("SEC-27 an audit event written in a rolled-back transaction disappears with it", async () => {
    await db
      .transaction(async tx => {
        await recordAudit(tx, {
          action: "organization.created",
          outcome: "success",
          actor: { type: "system" },
          requestId: requestId(),
          resourceType: "organization",
        });
        throw new Error("rollback");
      })
      .catch(() => undefined);
    expect(await db.$count(auditEvents)).toBe(0);
  });

  test("SEC-06 hostile client values never make the audit write fail", async () => {
    await recordAudit(db, {
      action: "oauth.authorize",
      outcome: "denied",
      actor: { type: "client", clientId: "c".repeat(500) },
      requestId: requestId(),
      resourceType: "oauth_client",
      resourceId: "r".repeat(1_000),
      organizationId: "../../etc",
      service: "NOT A KEY",
      metadata: { error: "e".repeat(100_000) },
    });
    const [row] = await db.select().from(auditEvents);
    expect(row?.organizationId).toBeNull();
    expect(row?.service).toBeNull();
  });

  test("SEC-27 policy versions are immutable", async () => {
    const owner = await insertTestUser(db);
    const org = await insertTestOrganization(db);
    const service = await insertTestService(db, { key: "svc", ownerUserId: owner.id });
    const [policy] = await db
      .insert(iamPolicies)
      .values({ organizationId: org.id, service: service.key, name: "Read", createdByUserId: owner.id })
      .returning();
    await db.insert(iamPolicyVersions).values({
      policyId: policy!.id,
      version: 1,
      document: policyDocument,
      documentHash: "a".repeat(64),
      createdByUserId: owner.id,
    });
    expect(await pgErrorCode(db.update(iamPolicyVersions).set({ documentHash: "b".repeat(64) }))).toBe("55000");
  });
});

async function twoOrganizations() {
  const owner = await insertTestUser(db);
  const alice = await insertTestUser(db);
  const orgA = await insertTestOrganization(db);
  const orgB = await insertTestOrganization(db);
  await insertTestMembership(db, { organizationId: orgA.id, userId: alice.id });
  const service = await insertTestService(db, { key: "svc", ownerUserId: owner.id });
  return { owner, alice, orgA, orgB, service };
}

describe("SEC-29 organization isolation constraints", () => {
  test("SEC-29 a grant needs a membership of the same organization", async () => {
    const { owner, alice, orgA, orgB, service } = await twoOrganizations();
    await db
      .insert(serviceGrants)
      .values({ organizationId: orgA.id, userId: alice.id, service: service.key, createdByUserId: owner.id });
    expect(
      await pgErrorCode(
        db
          .insert(serviceGrants)
          .values({ organizationId: orgB.id, userId: alice.id, service: service.key, createdByUserId: owner.id })
      )
    ).toBe("23503");
  });

  test("SEC-29 group members and attachments cannot cross organizations", async () => {
    const { owner, alice, orgA, orgB, service } = await twoOrganizations();
    const [groupB] = await db
      .insert(iamGroups)
      .values({ organizationId: orgB.id, name: "B", createdByUserId: owner.id })
      .returning();
    expect(
      await pgErrorCode(
        db
          .insert(iamGroupMembers)
          .values({ groupId: groupB!.id, organizationId: orgA.id, userId: alice.id, addedByUserId: owner.id })
      )
    ).toBe("23503");
    const [policyA] = await db
      .insert(iamPolicies)
      .values({ organizationId: orgA.id, service: service.key, name: "A", createdByUserId: owner.id })
      .returning();
    expect(
      await pgErrorCode(
        db.insert(iamPolicyAttachments).values({
          policyId: policyA!.id,
          organizationId: orgA.id,
          principalType: "group",
          principalGroupId: groupB!.id,
          createdByUserId: owner.id,
        })
      )
    ).toBe("23503");
    expect(
      await pgErrorCode(
        db.insert(iamPolicyAttachments).values({
          policyId: policyA!.id,
          organizationId: orgB.id,
          principalType: "role",
          principalRole: "member",
          createdByUserId: owner.id,
        })
      )
    ).toBe("23503");
    expect(
      await pgErrorCode(
        db.insert(iamPolicyAttachments).values({
          policyId: policyA!.id,
          organizationId: orgA.id,
          principalType: "user",
          principalUserId: alice.id,
          principalRole: "member",
          createdByUserId: owner.id,
        })
      )
    ).toBe("23514");
  });
});

describe("SEC-11 outbox", () => {
  test("SEC-11 the clear payload carries no recipient, link or token", async () => {
    const token = "tok_" + "x".repeat(40);
    await transactWithEmail(db, keyring, async (_tx, outbox) => {
      await outbox.enqueueEmail({
        template: "email.invitation",
        to: "alice@example.test",
        variables: {
          organizationName: "Acme",
          role: "member",
          inviterName: "Bob",
          acceptUrl: `https://auth.example.test/invitations/accept#token=${token}`,
          expiresAt: new Date().toISOString(),
        },
        deduplicationKey: "invitation:1",
      });
    });
    const [row] = await db.execute<{ payload: string; encrypted_payload: string }>(
      sql`select payload::text as payload, encrypted_payload from jobs`
    );
    for (const secret of [token, "#token=", "alice@example.test"]) {
      expect(row?.payload).not.toContain(secret);
      expect(row?.encrypted_payload).not.toContain(secret);
    }
    expect(decryptEmailPayload(keyring, row!.encrypted_payload).to).toBe("alice@example.test");
  });

  test("SEC-11 emails roll back with their mutation and deduplicate", async () => {
    await transactWithEmail(db, keyring, async (_tx, outbox) => {
      await outbox.enqueueEmail({
        template: "email.mfa_changed",
        to: "a@example.test",
        variables: { changedAt: "now" },
      });
      throw new Error("rollback");
    }).catch(() => undefined);
    expect(await db.$count(jobs)).toBe(0);
    const input = {
      template: "email.mfa_changed" as const,
      to: "a@example.test",
      variables: { changedAt: "now" },
      deduplicationKey: "k",
    };
    const first = await enqueueEmail(db, keyring, input);
    expect(await enqueueEmail(db, keyring, input)).toBe(first);
    expect(await db.$count(jobs)).toBe(1);
  });

  test("SEC-11 a terminal job cannot keep its encrypted payload", async () => {
    const id = await enqueueEmail(db, keyring, {
      template: "email.mfa_changed",
      to: "a@example.test",
      variables: { changedAt: "now" },
    });
    expect(
      await pgErrorCode(
        db
          .update(jobs)
          .set({ status: "failed", completedAt: new Date() })
          .where(sql`${jobs.id} = ${id}`)
      )
    ).toBe("23514");
    await db
      .update(jobs)
      .set({ status: "failed", completedAt: new Date(), encryptedPayload: null })
      .where(sql`${jobs.id} = ${id}`);
  });
});

describe("SEC-15 stored key versions", () => {
  test("SEC-15 a keyring without a stored version is refused", async () => {
    await enqueueEmail(db, keyring, {
      template: "email.mfa_changed",
      to: "a@example.test",
      variables: { changedAt: "now" },
    });
    expect(await listStoredKeyVersions(db)).toEqual([1]);
    await assertKeyringCoversDatabase(db, [1]);
    await expect(assertKeyringCoversDatabase(db, [2])).rejects.toThrow("lacks version(s) v1");
  });
});

describe("SEC-23 sessions", () => {
  test("SEC-23 the IP address column always stays null", async () => {
    const alice = await insertTestUser(db);
    expect(
      await pgErrorCode(
        db
          .insert(session)
          .values({ id: "s1", token: "t1", userId: alice.id, expiresAt: new Date(), ipAddress: "203.0.113.7" })
      )
    ).toBe("23514");
  });
});
