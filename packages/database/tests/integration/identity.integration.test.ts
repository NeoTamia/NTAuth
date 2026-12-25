import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { eq } from "drizzle-orm";
import { BootstrapAdminConflictError, bootstrapPlatformAdmin } from "@/bootstrap-admin";
import { createKeyring, generateKeyEntry } from "@/keyring";
import { decryptEmailPayload } from "@/outbox";
import { runResetMfaCli } from "@/reset-mfa-cli";
import { account, session, user } from "@/schema/auth";
import { auditEvents } from "@/schema/audit";
import { jobs } from "@/schema/jobs";
import { mfaEnrollments, platformRoleAssignments } from "@/schema/organizations";
import { createTestDatabase, insertTestUser, resetDatabase, testDatabaseUrl } from "@/test-support";

const { client, db } = await createTestDatabase();
const keys = generateKeyEntry(1);
const keyring = createKeyring(keys);
const HASH = "scrypt-hash-from-better-auth";

afterAll(async () => {
  await client.end();
});

beforeEach(async () => {
  await resetDatabase(db);
});

describe("P1 bootstrapPlatformAdmin", () => {
  test("P1 creates one verified platform administrator with a credential, audited", async () => {
    const result = await bootstrapPlatformAdmin(db, {
      email: " Admin@Example.test ",
      name: " Admin ",
      passwordHash: HASH,
    });
    expect(result.created).toBe(true);
    const [row] = await db.select().from(user).where(eq(user.id, result.userId));
    expect(row).toMatchObject({ email: "admin@example.test", name: "Admin", emailVerified: true, status: "active" });
    const [credential] = await db.select().from(account).where(eq(account.userId, result.userId));
    expect(credential).toMatchObject({ providerId: "credential", password: HASH });
    expect(await db.select().from(platformRoleAssignments)).toEqual([
      expect.objectContaining({ userId: result.userId, role: "platform_admin", createdByUserId: null }),
    ]);
    const audits = await db.select().from(auditEvents).where(eq(auditEvents.action, "platform_admin.bootstrapped"));
    expect(audits).toHaveLength(1);
    expect(JSON.stringify(audits)).not.toContain(HASH);
  });

  test("P1 is idempotent and never creates a second administrator", async () => {
    const first = await bootstrapPlatformAdmin(db, { email: "admin@example.test", name: "Admin", passwordHash: HASH });
    expect(await bootstrapPlatformAdmin(db, { email: "admin@example.test", name: "Other", passwordHash: "x" })).toEqual(
      {
        created: false,
        userId: first.userId,
      }
    );
    expect(
      await bootstrapPlatformAdmin(db, { email: "other@example.test", name: "Other", passwordHash: HASH })
    ).toEqual({
      created: false,
      userId: first.userId,
    });
    expect(await db.select().from(user)).toHaveLength(1);
    const [credential] = await db.select().from(account);
    expect(credential?.password).toBe(HASH);
  });

  test("P1 refuses to promote an existing identity", async () => {
    const existing = await insertTestUser(db, { email: "taken@example.test" });
    await expect(
      bootstrapPlatformAdmin(db, { email: "taken@example.test", name: "Admin", passwordHash: HASH })
    ).rejects.toBeInstanceOf(BootstrapAdminConflictError);
    expect(await db.select().from(platformRoleAssignments)).toHaveLength(0);
    const [row] = await db.select().from(user).where(eq(user.id, existing.id));
    expect(row?.name).toBe(existing.name);
  });

  test("P1 concurrent bootstraps create a single administrator", async () => {
    const results = await Promise.all(
      Array.from({ length: 5 }, (_value, index) =>
        bootstrapPlatformAdmin(db, { email: `admin${index}@example.test`, name: "Admin", passwordHash: HASH })
      )
    );
    expect(results.filter(result => result.created)).toHaveLength(1);
    expect(new Set(results.map(result => result.userId)).size).toBe(1);
    expect(await db.select().from(platformRoleAssignments)).toHaveLength(1);
  });
});

async function enrolledUser() {
  const target = await insertTestUser(db);
  await db.insert(mfaEnrollments).values({
    userId: target.id,
    encryptedSecret: keyring.encrypt("totp", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
    verifiedAt: new Date(),
    lastUsedCounter: 1,
    failedAttempts: 3,
  });
  await db.insert(session).values({
    id: `ses_${target.id}`,
    token: `tok_${target.id}`,
    userId: target.id,
    expiresAt: new Date(Date.now() + 60_000),
    mfaVerifiedUntil: new Date(Date.now() + 60_000),
  });
  return target;
}

const env = () => ({ DATABASE_URL: testDatabaseUrl(), DATA_ENCRYPTION_KEYS: keys });

describe("SEC-03 operator MFA reset CLI", () => {
  test("SEC-03 removes the enrollment and elevations, notifies and audits", async () => {
    const target = await enrolledUser();
    const lines: string[] = [];
    expect(await runResetMfaCli(["--email", target.email.toUpperCase()], env(), line => lines.push(line))).toBe(0);
    expect(await db.select().from(mfaEnrollments)).toHaveLength(0);
    const [row] = await db.select().from(session).where(eq(session.userId, target.id));
    expect(row?.mfaVerifiedUntil).toBeNull();
    const [job] = await db.select().from(jobs);
    expect(job?.payload.template).toBe("email.mfa_reset");
    expect(decryptEmailPayload(keyring, job?.encryptedPayload ?? "").to).toBe(target.email);
    const [event] = await db.select().from(auditEvents).where(eq(auditEvents.action, "mfa.reset"));
    expect(event).toMatchObject({ actorType: "system", resourceId: target.id, outcome: "success" });
    expect(event?.metadata).toMatchObject({ via: "cli", removed: true });
    expect(lines.join("\n")).not.toContain(keys);

    // Idempotent: a second run succeeds without another email.
    expect(await runResetMfaCli(["--user-id", target.id], env(), () => {})).toBe(0);
    expect(await db.select().from(jobs)).toHaveLength(1);
  });

  test("unknown user and bad arguments fail without changes", async () => {
    await enrolledUser();
    expect(await runResetMfaCli(["--email", "nobody@example.test"], env(), () => {})).toBe(1);
    expect(await runResetMfaCli([], env(), () => {})).toBe(2);
    expect(await runResetMfaCli(["--email", "a@example.test"], {}, () => {})).toBe(2);
    expect(await db.select().from(mfaEnrollments)).toHaveLength(1);
  });
});
