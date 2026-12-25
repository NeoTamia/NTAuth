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
// - S8: the user E2E_USER_EMAIL with no membership.
// Every user signs in with E2E_USER_PASSWORD.
import { createKeyring, schema, withTransaction, type Database } from "@neotamia/ntauth-database";
import {
  createAttachment,
  createCatalogEntry,
  createPolicy,
  createServiceGrant,
} from "@neotamia/ntauth-database/repositories/iam";
import { seedNtscout } from "@neotamia/ntauth-database/repositories/oauth";
import {
  createTestDatabase,
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestUser,
} from "@neotamia/ntauth-database/test-support";
import { hashPassword } from "better-auth/crypto";
import { bootstrap } from "../../src/cli/bootstrap";
import { loadApiEnv } from "../../src/env";

export const E2E_ORGANIZATIONS = {
  acme: { id: "0b6f3c2e-6a51-4d0e-9a54-000000000a01", name: "Acme", slug: "acme" },
  beta: { id: "0b6f3c2e-6a51-4d0e-9a54-000000000b02", name: "Beta", slug: "beta" },
} as const;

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

const { client, db } = await createTestDatabase({ max: 2 });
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

  await userWithPassword(db, required("E2E_USER_EMAIL"), "Alice E2E", passwordHash);
} finally {
  await client.end();
}
