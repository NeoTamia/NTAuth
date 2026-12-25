// Integration-test support: a migrated test database, truncation between tests, row factories
// for the socle tables and doubles of the frozen interfaces (spec 6.5). Never imported by runtime code.
import { sql } from "drizzle-orm";
import { createDatabase, type Database, type DatabaseConnection, type DatabaseOptions } from "./client";
import { runMigrations } from "./migrations";
import type { IamInvalidation, IamInvalidationScope } from "./repositories/iam";
import type { ActiveMembership, EligibleOrganization } from "./repositories/organizations";
import { session, user, type UserStatus } from "./schema/auth";
import { services } from "./schema/iam";
import {
  organizationMembers,
  organizations,
  platformRoleAssignments,
  type MembershipStatus,
  type OrganizationRole,
} from "./schema/organizations";

export function testDatabaseUrl(): string {
  const databaseUrl = process.env.TEST_DATABASE_URL;
  if (!databaseUrl || !new URL(databaseUrl).pathname.toLowerCase().includes("test")) {
    throw new Error("A safe TEST_DATABASE_URL containing 'test' in its database name is required");
  }
  return databaseUrl;
}

/** Migrated connection to the test database. Call `resetDatabase` between tests that need isolation. */
export async function createTestDatabase(options: DatabaseOptions = {}): Promise<DatabaseConnection> {
  const databaseUrl = testDatabaseUrl();
  await runMigrations(databaseUrl);
  const connection = createDatabase(databaseUrl, { max: 5, ...options });
  await resetDatabase(connection.db);
  return connection;
}

/**
 * Empties every application table. TRUNCATE does not fire the row-level audit delete guard,
 * which is what a test reset needs and what production code never does.
 */
export async function resetDatabase(db: Database): Promise<void> {
  const rows = await db.execute<{ tablename: string }>(
    sql`select tablename from pg_tables where schemaname = 'public' order by tablename`
  );
  if (rows.length === 0) return;
  const tables = rows.map(row => `"public"."${row.tablename.replaceAll('"', '""')}"`).join(", ");
  await db.execute(sql.raw(`truncate table ${tables} restart identity cascade`));
}

let sequence = 0;
const unique = () => `${Date.now().toString(36)}${(sequence += 1).toString(36)}`;

export interface TestUserInput {
  id?: string;
  email?: string;
  name?: string;
  status?: UserStatus;
  emailVerified?: boolean;
}

/** Inserts a user row directly (no credential: API tests add one with Better Auth's hasher). */
export async function insertTestUser(db: Database, input: TestUserInput = {}): Promise<typeof user.$inferSelect> {
  const id = input.id ?? `usr_${unique()}`;
  const status = input.status ?? "active";
  const [row] = await db
    .insert(user)
    .values({
      id,
      email: (input.email ?? `${id}@example.test`).toLowerCase(),
      name: input.name ?? `Test ${id}`,
      emailVerified: input.emailVerified ?? true,
      status,
      deletedAt: status === "deleted" ? new Date() : null,
    })
    .returning();
  if (!row) throw new Error("Test user insert returned no row");
  return row;
}

export async function insertTestOrganization(
  db: Database,
  input: { name?: string; slug?: string; status?: "active" | "suspended" } = {}
): Promise<typeof organizations.$inferSelect> {
  const suffix = unique();
  const [row] = await db
    .insert(organizations)
    .values({
      name: input.name ?? `Org ${suffix}`,
      slug: input.slug ?? `org-${suffix}`,
      status: input.status ?? "active",
    })
    .returning();
  if (!row) throw new Error("Test organization insert returned no row");
  return row;
}

export async function insertTestMembership(
  db: Database,
  input: { organizationId: string; userId: string; role?: OrganizationRole; status?: MembershipStatus }
): Promise<typeof organizationMembers.$inferSelect> {
  const [row] = await db
    .insert(organizationMembers)
    .values({ ...input, role: input.role ?? "member", status: input.status ?? "active" })
    .returning();
  if (!row) throw new Error("Test membership insert returned no row");
  return row;
}

export async function grantTestPlatformAdmin(db: Database, userId: string): Promise<void> {
  await db.insert(platformRoleAssignments).values({ userId, role: "platform_admin" });
}

export async function insertTestService(
  db: Database,
  input: { key?: string; name?: string; ownerUserId: string }
): Promise<typeof services.$inferSelect> {
  const [row] = await db
    .insert(services)
    .values({ key: input.key ?? `svc-${unique()}`, name: input.name ?? "Test service", ownerUserId: input.ownerUserId })
    .returning();
  if (!row) throw new Error("Test service insert returned no row");
  return row;
}

/** Sets or clears the MFA elevation of a session, as an MFA challenge would (guard tests). */
export async function setTestSessionElevation(db: Database, sessionId: string, until: Date | null): Promise<void> {
  await db
    .update(session)
    .set({ mfaVerifiedUntil: until })
    .where(sql`${session.id} = ${sessionId}`);
}

/** Records invalidations instead of publishing them. */
export function createRecordingIamInvalidation(): IamInvalidation & { scopes: IamInvalidationScope[] } {
  const scopes: IamInvalidationScope[] = [];
  return {
    scopes,
    async invalidate(next) {
      scopes.push(...next);
    },
  };
}

/** In-memory doubles of the frozen L2 and L3 lookups, for lots that test before those land. */
export function createMembershipDirectoryDouble(seed: {
  memberships?: ActiveMembership[];
  eligible?: Record<string, EligibleOrganization[]>;
  grants?: { userId: string; organizationId: string; service: string }[];
}) {
  return {
    async getActiveMembership(_db: unknown, userId: string, organizationId: string): Promise<ActiveMembership | null> {
      return (
        seed.memberships?.find(entry => entry.userId === userId && entry.organizationId === organizationId) ?? null
      );
    },
    async listEligibleOrganizations(_db: unknown, userId: string, service: string): Promise<EligibleOrganization[]> {
      return seed.eligible?.[`${userId}:${service}`] ?? [];
    },
    async hasActiveServiceGrant(
      _db: unknown,
      subject: { userId: string; organizationId: string; service: string }
    ): Promise<boolean> {
      return (seed.grants ?? []).some(
        grant =>
          grant.userId === subject.userId &&
          grant.organizationId === subject.organizationId &&
          grant.service === subject.service
      );
    },
  };
}
