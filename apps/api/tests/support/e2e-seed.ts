// oxlint-disable eslint/no-await-in-loop -- fixtures are written one after another on purpose.
// Prepares the browser tests (root playwright.config.ts): migrates and empties TEST_DATABASE_URL,
// then seeds, with the API's own code paths where one exists:
// - P1: one platform administrator per project, `admin.<project>@e2e.test`, the first through the
//   bootstrap CLI module (first signing key included, SEC-35), each with a verified TOTP enrollment
//   on E2E_ADMIN_TOTP_SECRET (one enrollment each, so the projects never share a TOTP counter);
// - P1: the NTScout service and public client (redirect URIs of the test RP), its catalogue;
// - P6: organizations Acme and Beta (fixed IDs), a "Lecture des rapports" policy attached to the
//   `member` role in each, and one set of users per Playwright project and scenario, so that a test
//   never depends on the consent or the grants another test left behind;
// - L6 screens: per project, an organization owned by `owner.<project>` with members, an admin, a
//   group "Analystes" holding a policy and a member with an NTScout grant, 60 audit events (two
//   pages), a suspended and a deletable account, and one enrolled administrator per journey that
//   elevates its session (a TOTP code is single use per user);
// - S8: the user E2E_USER_EMAIL with no membership.
// Every user signs in with E2E_USER_PASSWORD.
//
// E2E_SEED_TARGET=development seeds DATABASE_URL instead of TEST_DATABASE_URL: the development
// database, for the run on the Nook stack (playwright.nook.config.ts). The seed empties it only when it holds
// nothing but its own fixtures, so real development data is never wiped.
import {
  createDatabase,
  createKeyring,
  maskEmail,
  recordAudit,
  runMigrations,
  schema,
  withTransaction,
  type Database,
  type DatabaseConnection,
} from "@neotamia/ntauth-database";
import {
  addGroupMember,
  createAttachment,
  createCatalogEntry,
  createGroup,
  createPolicy,
  createServiceGrant,
} from "@neotamia/ntauth-database/repositories/iam";
import { seedNtscout } from "@neotamia/ntauth-database/repositories/oauth";
import {
  createTestDatabase,
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestUser,
  resetDatabase,
} from "@neotamia/ntauth-database/test-support";
import { RedisClient } from "bun";
import { sql } from "drizzle-orm";
import { hashPassword } from "better-auth/crypto";
import { bootstrap } from "../../src/cli/bootstrap";
import { loadApiEnv } from "../../src/env";

export const E2E_ORGANIZATIONS = {
  acme: { id: "0b6f3c2e-6a51-4d0e-9a54-000000000a01", name: "Acme", slug: "acme" },
  beta: { id: "0b6f3c2e-6a51-4d0e-9a54-000000000b02", name: "Beta", slug: "beta" },
} as const;

/** Organization of each project's account journeys (P3, P5, P10), owned by `owner.<project>`. */
export const E2E_PROJECT_ORGANIZATIONS = {
  chromium: "0b6f3c2e-6a51-4d0e-9a54-000000000c01",
  mobile: "0b6f3c2e-6a51-4d0e-9a54-000000000c02",
} as const;

/** Account journeys of lot L6 on real data, one user each per project. */
export const E2E_ACCOUNT_USERS = ["profile", "password", "sessions", "mfa", "reset", "nav"] as const;

/**
 * Enrolled platform administrators of the journeys that elevate a session, one per journey: a TOTP
 * code is accepted once per user, so two journeys within 30 s must not share an administrator.
 */
export const E2E_ELEVATED_ADMINS = ["stepup", "users", "clients", "keys", "owners"] as const;

/** Users per Playwright project: `<scenario>.<project>@e2e.test`. */
export const E2E_PROJECTS = ["chromium", "mobile"] as const;
export const E2E_SCENARIOS = {
  /** Member of Acme and Beta with a grant in both: the full P7 journey. */
  p7: ["acme", "beta"],
  /** One eligible organization (D10). */
  solo: ["acme"],
  /** Member of Acme without any grant: no eligible organization. */
  none: [],
  /** Refuses the consent. */
  refuse: ["acme"],
  /** Goes back in the browser during the flow. */
  back: ["acme"],
  /** Loses the grant while signed in to NTScout (P7 step 10). */
  revoke: ["acme"],
  /** Signs out of NTAuth with an offline_access grant: NTScout keeps access. */
  offline: ["acme"],
  /** Signs out of NTAuth without offline_access: NTScout loses access. */
  online: ["acme"],
  /** Walks sign-in, organization and consent with the keyboard only. */
  keyboard: ["acme", "beta"],
  /** Revokes the NTScout consent from the connected applications page (NTAUTH-138). */
  consent: ["acme"],
} as const satisfies Record<string, readonly (keyof typeof E2E_ORGANIZATIONS)[]>;

const READ_REPORTS = {
  version: "2026-01-01",
  statements: [
    { sid: "ReadReports", effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] },
  ],
};

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

async function userWithPassword(db: Database, email: string, name: string, passwordHash: string): Promise<string> {
  const user = await insertTestUser(db, { email, name });
  await db.insert(schema.account).values({
    id: `acc_${user.id}`,
    accountId: user.id,
    providerId: "credential",
    userId: user.id,
    password: passwordHash,
  });
  return user.id;
}

const password = required("E2E_USER_PASSWORD");
const rpOrigin = required("E2E_RP_ORIGIN");
const env = await loadApiEnv();
const keyring = createKeyring(required("DATA_ENCRYPTION_KEYS"));

/** The target database, migrated and emptied; refuses a database with data of its own. */
async function targetDatabase(): Promise<DatabaseConnection> {
  if (process.env.E2E_SEED_TARGET !== "development") return createTestDatabase({ max: 2 });
  const url = required("DATABASE_URL");
  await runMigrations(url);
  const connection = createDatabase(url, { max: 2 });
  const foreign = await connection.db.execute<{ count: number }>(
    // Deleted accounts are anonymized (`deleted+<id>@invalid`), including the one a journey deletes.
    sql`select count(*)::int as count from "user" where email not like '%@e2e.test' and email <> ${required("E2E_USER_EMAIL")} and status <> 'deleted'`
  );
  if ((foreign[0]?.count ?? 0) > 0) {
    await connection.client.end();
    throw new Error("DATABASE_URL holds accounts that are not E2E fixtures: refusing to empty it");
  }
  await resetDatabase(connection.db);
  // The development Redis keeps rate-limit counters between runs: drop those only (`ntauth:rl:*`),
  // so a rerun starts from fresh limits without touching anything else in Redis.
  const redis = new RedisClient(required("REDIS_URL"));
  try {
    let cursor = "0";
    do {
      const [next, keys] = (await redis.send("SCAN", [cursor, "MATCH", "ntauth:rl:*", "COUNT", "500"])) as [
        string,
        string[],
      ];
      if (keys.length > 0) await redis.send("DEL", keys);
      cursor = next;
    } while (cursor !== "0");
  } finally {
    redis.close();
  }
  return connection;
}

const { client, db } = await targetDatabase();
try {
  const passwordHash = await hashPassword(password);
  const [firstProject, ...otherProjects] = E2E_PROJECTS;
  const admin = await bootstrap(env, { email: `admin.${firstProject}@e2e.test`, name: "Camille Admin", password });
  const adminIds = [admin.userId];
  for (const project of otherProjects) {
    const userId = await userWithPassword(db, `admin.${project}@e2e.test`, "Camille Admin", passwordHash);
    await grantTestPlatformAdmin(db, userId);
    adminIds.push(userId);
  }
  for (const userId of adminIds) {
    await db.insert(schema.mfaEnrollments).values({
      userId,
      encryptedSecret: keyring.encrypt("totp", required("E2E_ADMIN_TOTP_SECRET")),
      verifiedAt: new Date(),
    });
  }
  await seedNtscout(db, { redirectUris: [`${rpOrigin}/callback`], postLogoutRedirectUris: [`${rpOrigin}/signed-out`] });
  // A job the worker gave up on (NTAUTH-144): its encrypted part is gone, the /admin alerts show the
  // masked recipient kept at enqueue time. Written as the worker leaves it, so it never runs.
  await db.insert(schema.jobs).values({
    type: "email",
    payload: { template: "email.invitation", locale: "fr" },
    recipientHint: maskEmail("bounced@e2e.test"),
    status: "failed",
    attempts: 5,
    lastErrorCode: "SMTP_REJECTED",
    completedAt: new Date(),
  });

  const actor = { userId: admin.userId, requestId: crypto.randomUUID() };
  await db.insert(schema.organizations).values(Object.values(E2E_ORGANIZATIONS));
  await withTransaction(db, async tx => {
    for (const [kind, identifier] of [
      ["action", "ntscout:report:read"],
      ["resource", "ntscout:report:*"],
    ] as const) {
      await createCatalogEntry(tx, actor, "ntscout", { kind, identifier });
    }
    for (const organization of Object.values(E2E_ORGANIZATIONS)) {
      const policy = await createPolicy(tx, actor, organization.id, {
        service: "ntscout",
        name: "Lecture des rapports",
        document: READ_REPORTS,
      });
      await createAttachment(tx, actor, policy.id, { type: "role", role: "member" });
    }
  });

  for (const project of E2E_PROJECTS) {
    for (const [scenario, organizations] of Object.entries(E2E_SCENARIOS)) {
      const userId = await userWithPassword(db, `${scenario}.${project}@e2e.test`, `Alice ${scenario}`, passwordHash);
      const memberships = organizations.length > 0 ? organizations : (["acme"] as const);
      for (const key of memberships) {
        await insertTestMembership(db, { organizationId: E2E_ORGANIZATIONS[key].id, userId });
      }
      await withTransaction(db, async tx => {
        for (const key of organizations) {
          await createServiceGrant(tx, actor, E2E_ORGANIZATIONS[key].id, { service: "ntscout", userId });
        }
      });
    }
  }

  for (const project of E2E_PROJECTS) {
    const organizationId = E2E_PROJECT_ORGANIZATIONS[project];
    await db
      .insert(schema.organizations)
      .values({ id: organizationId, name: `Orga ${project}`, slug: `orga-${project}` });
    const members = [
      ["owner", "Olivia Owner", "owner"],
      ["member1", "Bruno Membre", "member"],
      ["member2", "Chloé Membre", "member"],
      ["orgadmin", "Bob Admin", "admin"],
      ["member3", "Diane Membre", "member"],
      ["analyst", "Alice Durand", "member"],
    ] as const;
    const memberIds: Partial<Record<(typeof members)[number][0], string>> = {};
    for (const [key, name, role] of members) {
      const userId = await userWithPassword(db, `${key}.${project}@e2e.test`, name, passwordHash);
      await insertTestMembership(db, { organizationId, userId, role });
      memberIds[key] = userId;
    }
    const analyst = memberIds.analyst ?? "";
    await withTransaction(db, async tx => {
      const policy = await createPolicy(tx, actor, organizationId, {
        service: "ntscout",
        name: "Lecture des rapports",
        document: READ_REPORTS,
      });
      const group = await createGroup(tx, actor, organizationId, { name: "Analystes" });
      await addGroupMember(tx, actor, group.id, analyst);
      await createAttachment(tx, actor, policy.id, { type: "group", groupId: group.id });
      await createServiceGrant(tx, actor, organizationId, { service: "ntscout", userId: analyst });
      // More than one page of the organization audit (50 rows).
      for (let index = 0; index < 60; index += 1) {
        await recordAudit(tx, {
          action: "organization.updated",
          outcome: "success",
          actor: { type: "user", userId: memberIds.owner ?? "" },
          requestId: crypto.randomUUID(),
          resourceType: "organization",
          resourceId: organizationId,
          organizationId,
          metadata: { fields: "name" },
        });
      }
    });
    await userWithPassword(db, `deletable.${project}@e2e.test`, "Hugo Blanc", passwordHash);
    const suspended = await userWithPassword(db, `suspended.${project}@e2e.test`, "Zoé Petit", passwordHash);
    await db
      .update(schema.user)
      .set({ status: "suspended" })
      .where(sql`${schema.user.id} = ${suspended}`);
    for (const key of E2E_ACCOUNT_USERS) {
      await userWithPassword(db, `${key}.${project}@e2e.test`, `Alice ${key}`, passwordHash);
    }
    // P2: a platform administrator not enrolled yet, and one enrolled for the step-up journey.
    await grantTestPlatformAdmin(
      db,
      await userWithPassword(db, `padmin.${project}@e2e.test`, "Paul Admin", passwordHash)
    );
    for (const key of E2E_ELEVATED_ADMINS) {
      const name = key === "stepup" ? "Sacha Admin" : `Sacha ${key}`;
      const userId = await userWithPassword(db, `${key}.${project}@e2e.test`, name, passwordHash);
      await grantTestPlatformAdmin(db, userId);
      await db.insert(schema.mfaEnrollments).values({
        userId,
        encryptedSecret: keyring.encrypt("totp", required("E2E_ADMIN_TOTP_SECRET")),
        verifiedAt: new Date(),
      });
    }
  }

  await userWithPassword(db, required("E2E_USER_EMAIL"), "Alice E2E", passwordHash);
} finally {
  await client.end();
}
