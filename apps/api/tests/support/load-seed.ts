// oxlint-disable eslint/no-await-in-loop -- fixtures are written one after another on purpose.
// Fixtures of the load test (SEC-16, tooling/load/run.ts): migrates and empties TEST_DATABASE_URL,
// bootstraps an administrator (first signing key), seeds the NTScout client with the load test's
// redirect URI, then LOAD_USERS throwaway users, each alone in an organization of its own with an
// NTScout grant and a policy attached to the `member` role. Writes the accounts to
// LOAD_FIXTURE_FILE (outside the repository); every account signs in with LOAD_PASSWORD.
import { withTransaction } from "@neotamia/ntauth-database";
import {
  createAttachment,
  createCatalogEntry,
  createPolicy,
  createServiceGrant,
} from "@neotamia/ntauth-database/repositories/iam";
import { seedNtscout } from "@neotamia/ntauth-database/repositories/oauth";
import {
  createTestDatabase,
  insertTestMembership,
  insertTestOrganization,
  insertTestUser,
} from "@neotamia/ntauth-database/test-support";
import { schema } from "@neotamia/ntauth-database";
import { hashPassword } from "better-auth/crypto";
import { bootstrap } from "../../src/cli/bootstrap";
import { loadApiEnv } from "../../src/env";

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

const users = Number(required("LOAD_USERS"));
const password = required("LOAD_PASSWORD");
const fixtureFile = required("LOAD_FIXTURE_FILE");
const redirectUri = required("LOAD_REDIRECT_URI");

const { client, db } = await createTestDatabase({ max: 2 });
try {
  const admin = await bootstrap(await loadApiEnv(), { email: "load-admin@load.test", name: "Load admin", password });
  await seedNtscout(db, { redirectUris: [redirectUri], postLogoutRedirectUris: [] });
  const actor = { userId: admin.userId, requestId: crypto.randomUUID() };
  await withTransaction(db, async tx => {
    await createCatalogEntry(tx, actor, "ntscout", { kind: "action", identifier: "ntscout:report:read" });
    await createCatalogEntry(tx, actor, "ntscout", { kind: "resource", identifier: "ntscout:report:*" });
  });

  const passwordHash = await hashPassword(password);
  const accounts: { email: string; userId: string; organizationId: string }[] = [];
  for (let index = 0; index < users; index += 1) {
    const email = `load-${index}@load.test`;
    const user = await insertTestUser(db, { email, name: `Load ${index}` });
    await db.insert(schema.account).values({
      id: `acc_${user.id}`,
      accountId: user.id,
      providerId: "credential",
      userId: user.id,
      password: passwordHash,
    });
    const organization = await insertTestOrganization(db, { name: `Load org ${index}`, slug: `load-org-${index}` });
    await insertTestMembership(db, { organizationId: organization.id, userId: user.id });
    await withTransaction(db, async tx => {
      await createServiceGrant(tx, actor, organization.id, { service: "ntscout", userId: user.id });
      const policy = await createPolicy(tx, actor, organization.id, {
        service: "ntscout",
        name: "Lecture des rapports",
        document: {
          version: "2026-01-01",
          statements: [
            { sid: "Read", effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] },
          ],
        },
      });
      await createAttachment(tx, actor, policy.id, { type: "role", role: "member" });
    });
    accounts.push({ email, userId: user.id, organizationId: organization.id });
  }
  await Bun.write(fixtureFile, JSON.stringify(accounts));
} finally {
  await client.end();
}
