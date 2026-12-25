// Shared IAM test world: two organizations (Acme and Globex), their owners, an Acme admin and
// member, a service owner, an elevated platform administrator and the ntscout service with a
// catalogue. Access tokens come from the test double of the frozen AccessTokenVerifier until L4.
import { schema } from "@neotamia/ntauth-database";
import {
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestOrganization,
  setTestSessionElevation,
} from "@neotamia/ntauth-database/test-support";
import { NTSCOUT_AUDIENCE } from "@neotamia/permissions";
import { MINUTE } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { createTestAccessTokens } from "../../support/access-token";
import { TEST_ISSUER } from "../../support/env";
import { createUserWithPassword, signIn } from "../../support/runtime";

export type Client = Awaited<ReturnType<typeof signIn>>;
export type TestTokens = Awaited<ReturnType<typeof createTestAccessTokens>>;

export const READ_DOCUMENT = {
  version: "2026-01-01",
  statements: [
    { sid: "ReadReports", effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] },
  ],
} as const;

export const DENY_DOCUMENT = {
  version: "2026-01-01",
  statements: [
    { sid: "DenyArchived", effect: "Deny", actions: ["ntscout:report:read"], resources: ["ntscout:report:archived"] },
  ],
} as const;

export async function elevate(runtime: Runtime, userId: string): Promise<void> {
  const db = runtime.connection.db;
  await db
    .insert(schema.mfaEnrollments)
    .values({ userId, encryptedSecret: "v1:AAAAAAAAAAAAAAAA:AAAA", verifiedAt: new Date() })
    .onConflictDoNothing();
  const sessions = await db.select().from(schema.session).where(eq(schema.session.userId, userId));
  for (const session of sessions) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a handful of sessions, set one by one.
    await setTestSessionElevation(db, session.id, new Date(Date.now() + 10 * MINUTE));
  }
}

export async function createIamWorld(runtime: Runtime, tokens: TestTokens) {
  const db = runtime.connection.db;
  const acme = await insertTestOrganization(db, { name: "Acme" });
  const globex = await insertTestOrganization(db, { name: "Globex" });

  const people = {
    owner: await createUserWithPassword(runtime, { name: "Olivia Owner" }),
    admin: await createUserWithPassword(runtime, { name: "Adam Admin" }),
    alice: await createUserWithPassword(runtime, { name: "Alice Member" }),
    bob: await createUserWithPassword(runtime, { name: "Bob Member" }),
    globexOwner: await createUserWithPassword(runtime, { name: "Gina Globex" }),
    serviceOwner: await createUserWithPassword(runtime, { name: "Sam Service" }),
    platformAdmin: await createUserWithPassword(runtime, { name: "Pat Platform" }),
  };
  await insertTestMembership(db, { organizationId: acme.id, userId: people.owner.id, role: "owner" });
  await insertTestMembership(db, { organizationId: acme.id, userId: people.admin.id, role: "admin" });
  await insertTestMembership(db, { organizationId: acme.id, userId: people.alice.id, role: "member" });
  await insertTestMembership(db, { organizationId: acme.id, userId: people.bob.id, role: "member" });
  await insertTestMembership(db, { organizationId: globex.id, userId: people.globexOwner.id, role: "owner" });
  await insertTestMembership(db, { organizationId: globex.id, userId: people.alice.id, role: "member" });
  await grantTestPlatformAdmin(db, people.platformAdmin.id);

  const clients = {
    owner: await signIn(runtime, people.owner),
    admin: await signIn(runtime, people.admin),
    alice: await signIn(runtime, people.alice),
    bob: await signIn(runtime, people.bob),
    globexOwner: await signIn(runtime, people.globexOwner),
    serviceOwner: await signIn(runtime, people.serviceOwner),
    platformAdmin: await signIn(runtime, people.platformAdmin),
  };
  await elevate(runtime, people.platformAdmin.id);

  const created = await clients.platformAdmin.post("/api/v1/services", {
    key: "ntscout",
    name: "NTScout",
    ownerUserId: people.serviceOwner.id,
  });
  if (created.status !== 201) throw new Error(`service creation failed: ${created.status} ${created.text}`);
  for (const [kind, identifier] of [
    ["action", "ntscout:report:read"],
    ["action", "ntscout:report:write"],
    ["resource", "ntscout:report:*"],
    ["resource", "ntscout:report:archived"],
  ] as const) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- catalogue entries are created in order.
    const entry = await clients.serviceOwner.post("/api/v1/services/ntscout/catalog", { kind, identifier });
    if (entry.status !== 201) throw new Error(`catalogue entry failed: ${entry.status} ${entry.text}`);
  }

  /** Access token of `userId` for (organization, ntscout), as L4 will issue it. */
  function tokenFor(userId: string, organizationId: string, overrides: Record<string, unknown> = {}) {
    return tokens.sign({
      sub: userId,
      aud: [NTSCOUT_AUDIENCE, `${TEST_ISSUER}/oauth2/userinfo`],
      azp: "ntscout",
      client_id: "ntscout",
      sid: "session-test",
      organization_id: organizationId,
      service: "ntscout",
      scope: "openid ntscout:access",
      ...overrides,
    } as Parameters<TestTokens["sign"]>[0]);
  }

  return { db, acme, globex, people, clients, tokenFor };
}

export type IamWorld = Awaited<ReturnType<typeof createIamWorld>>;

/** Effective policies through the Bearer path, like `@neotamia/elysia-auth` calls them. */
export async function effectiveWithToken(
  runtime: Runtime,
  token: string,
  query: { organizationId: string; service?: string },
  headers: Record<string, string> = {}
) {
  const url = `https://auth.example.test/api/v1/iam/effective-policies?organization_id=${query.organizationId}&service=${query.service ?? "ntscout"}`;
  const response = await runtime.app.handle(
    new Request(url, { headers: { authorization: `Bearer ${token}`, ...headers } })
  );
  const text = await response.text();
  return {
    status: response.status,
    headers: response.headers,
    body: (text ? JSON.parse(text) : undefined) as {
      etag: string;
      statements: unknown[];
      policies: { id: string; name: string; version: number }[];
      code?: string;
      conditionContext?: unknown;
    },
  };
}
