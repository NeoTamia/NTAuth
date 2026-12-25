// Fixtures of the L2 integration suites: actors with a signed-in browser, platform administrators
// with an MFA elevation, and a detector for lot L3's frozen stub.
import { createKeyring, NotImplementedError, schema, withTransaction, type Keyring } from "@neotamia/ntauth-database";
import { revokeMemberIamState } from "@neotamia/ntauth-database/repositories/iam";
import type { MemberIamRevoker } from "@neotamia/ntauth-database/repositories/organizations";
import {
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestOrganization,
  setTestSessionElevation,
  type TestUserInput,
} from "@neotamia/ntauth-database/test-support";
import { fixtures, MINUTE, type TestClock, type TestHttpClient } from "@neotamia/ntauth-test-utils";
import { eq, sql } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { createTestRuntime, createUserWithPassword, signIn } from "../../support/runtime";

export interface L2Runtime {
  runtime: Runtime;
  keyring: Keyring;
}

/** Runtime with a known DATA_ENCRYPTION_KEYS, so tests can open the outbox like the worker does. */
export async function createL2Runtime(clock: TestClock): Promise<L2Runtime> {
  const keys = fixtures.keyEntry("v1");
  const runtime = await createTestRuntime({ env: { DATA_ENCRYPTION_KEYS: keys }, overrides: { clock } });
  return { runtime, keyring: createKeyring(keys) };
}

export interface Actor {
  id: string;
  email: string;
  name: string;
  password: string;
  client: TestHttpClient;
}

export async function signedInUser(runtime: Runtime, input: TestUserInput = {}): Promise<Actor> {
  const user = await createUserWithPassword(runtime, input);
  const client = await signIn(runtime, user);
  return { id: user.id, email: user.email, name: user.name, password: user.password, client };
}

/** Enrolled platform administrator; `elevated` (default) gives every session a 10-minute elevation. */
export async function platformAdmin(
  runtime: Runtime,
  clock: TestClock,
  options: { elevated?: boolean } = {}
): Promise<Actor> {
  const user = await createUserWithPassword(runtime);
  await grantTestPlatformAdmin(runtime.connection.db, user.id);
  await runtime.connection.db
    .insert(schema.mfaEnrollments)
    .values({ userId: user.id, encryptedSecret: "v1:test:secret", verifiedAt: clock.now() });
  const client = await signIn(runtime, user);
  if (options.elevated !== false) await elevate(runtime, clock, user.id);
  return { id: user.id, email: user.email, name: user.name, password: user.password, client };
}

export async function elevate(runtime: Runtime, clock: TestClock, userId: string): Promise<void> {
  const sessions = await runtime.connection.db
    .select({ id: schema.session.id })
    .from(schema.session)
    .where(eq(schema.session.userId, userId));
  for (const row of sessions) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a user has one or two sessions here.
    await setTestSessionElevation(runtime.connection.db, row.id, new Date(clock.now().getTime() + 10 * MINUTE));
  }
}

export type Role = "owner" | "admin" | "member";

/** An organization with one signed-in member per requested role. */
export async function organizationWith<const R extends readonly Role[]>(runtime: Runtime, roles: R) {
  const organization = await insertTestOrganization(runtime.connection.db);
  const members: Actor[] = [];
  for (const role of roles) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- sequential fixtures keep emails and IDs readable.
    const actor = await signedInUser(runtime);
    // oxlint-disable-next-line eslint/no-await-in-loop -- see above.
    await insertTestMembership(runtime.connection.db, { organizationId: organization.id, userId: actor.id, role });
    members.push(actor);
  }
  return { organization, members };
}

export async function membershipOf(runtime: Runtime, organizationId: string, userId: string) {
  const [row] = await runtime.connection.db
    .select()
    .from(schema.organizationMembers)
    .where(
      sql`${schema.organizationMembers.organizationId} = ${organizationId} and ${schema.organizationMembers.userId} = ${userId}`
    );
  return row;
}

export async function auditRows(runtime: Runtime, action: string) {
  return runtime.connection.db
    .select()
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.action, action))
    .orderBy(schema.auditEvents.createdAt);
}

/**
 * Double of lot L3's `revokeMemberIamState` that records each call and what its transaction sees:
 * the membership already `removed` proves the call joined the removal's transaction.
 */
export function recordingMemberIamRevoker() {
  const calls: { organizationId: string; userId: string; statusSeen: string | undefined }[] = [];
  const revoke: MemberIamRevoker = async (tx, organizationId, userId) => {
    const rows = await tx.execute<{ status: string }>(
      sql`select status from organization_members where organization_id = ${organizationId} and user_id = ${userId}`
    );
    calls.push({ organizationId, userId, statusSeen: rows[0]?.status });
    return { revokedGrants: 1, detachedPolicies: 2, removedFromGroups: 3 };
  };
  return { calls, revoke };
}

class ProbeRollback extends Error {}

/**
 * Whether lot L3 replaced its frozen stub. Route-level removal and deletion tests call the real
 * function, so they only run once L3 is merged; the repository tests inject the double above.
 */
export async function memberIamRevocationAvailable(runtime: Runtime): Promise<boolean> {
  try {
    await withTransaction(runtime.connection.db, async tx => {
      await revokeMemberIamState(tx, crypto.randomUUID(), "probe-user");
      throw new ProbeRollback();
    });
  } catch (error) {
    if (error instanceof NotImplementedError) return false;
    if (error instanceof ProbeRollback) return true;
    throw error;
  }
  return true;
}
