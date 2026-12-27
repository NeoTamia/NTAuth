// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createKeyring, decryptEmailPayload, schema } from "@neotamia/ntauth-database";
import {
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  resetDatabase,
} from "@neotamia/ntauth-database/test-support";
import { fixtures, MINUTE, SECOND } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import { FORGOT_PASSWORD_MIN_DURATION_MS } from "@/routes/identity/passwords";
import { TEST_ORIGIN } from "../../support/env";
import { browser, createUserWithPassword, signIn } from "../../support/runtime";
import { auditEvents, createAdmin, createIdentityHarness, emailJobs, type IdentityHarness } from "./helpers";

const keys = fixtures.keyEntry("v1");
const keyring = createKeyring(keys);
let harness: IdentityHarness;

beforeAll(async () => {
  harness = await createIdentityHarness({ DATA_ENCRYPTION_KEYS: keys });
});

afterAll(async () => {
  await harness.runtime.close();
});

beforeEach(async () => {
  await resetDatabase(harness.runtime.connection.db);
  harness.clock.set(new Date());
  harness.newPeer();
});

const anonymous = () => browser(harness.runtime);

/**
 * A live OAuth refresh token per session of the user, as the provider of lot L4 stores them; with
 * `offline`, an `offline_access` one per session too.
 */
async function seedRefreshTokens(userId: string, options: { offline?: boolean } = {}): Promise<void> {
  const { db } = harness.runtime.connection;
  await db
    .insert(schema.oauthClient)
    .values({ id: "cli_test", clientId: "test-client", redirectUris: ["https://rp.example.test/cb"] })
    .onConflictDoNothing();
  const sessions = await sessionsOf(userId);
  for (const row of sessions) {
    await db.insert(schema.oauthRefreshToken).values({
      id: `rt_${row.id}`,
      token: fixtures.opaqueToken(),
      clientId: "test-client",
      sessionId: row.id,
      userId,
      expiresAt: new Date(Date.now() + 86_400_000),
      scopes: ["openid"],
    });
    if (options.offline) {
      await db.insert(schema.oauthRefreshToken).values({
        id: `rt_offline_${row.id}`,
        token: fixtures.opaqueToken(),
        clientId: "test-client",
        sessionId: row.id,
        userId,
        expiresAt: new Date(Date.now() + 86_400_000),
        scopes: ["openid", "offline_access"],
      });
    }
  }
}

async function liveRefreshTokens(userId: string) {
  const rows = await harness.runtime.connection.db
    .select()
    .from(schema.oauthRefreshToken)
    .where(eq(schema.oauthRefreshToken.userId, userId));
  return rows.filter(row => row.revoked === null);
}

async function sessionsOf(userId: string) {
  return harness.runtime.connection.db.select().from(schema.session).where(eq(schema.session.userId, userId));
}

/** Token of the last password reset email, read the way the worker reads it. */
async function lastResetToken(): Promise<string> {
  const jobs = await emailJobs(harness.runtime, "email.password_reset");
  const job = jobs.at(-1);
  if (!job?.encryptedPayload) throw new Error("no reset email");
  const { variables } = decryptEmailPayload(keyring, job.encryptedPayload) as { variables: { resetUrl: string } };
  const url = new URL(variables.resetUrl);
  expect(`${url.origin}${url.pathname}`).toBe(`${TEST_ORIGIN}/reset-password`);
  expect(url.search).toBe("");
  return new URLSearchParams(url.hash.slice(1)).get("token") ?? "";
}

describe("P4 and SEC-25 password recovery", () => {
  test("SEC-25 forgot answers the same, in bounded time, whether the account exists or not", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    const suspended = await createUserWithPassword(harness.runtime, { status: "suspended" });
    const answers = [];
    for (const email of [alice.email, fixtures.email("nobody"), suspended.email]) {
      const started = performance.now();
      const response = await anonymous().post("/api/v1/password/forgot", { email });
      answers.push({ status: response.status, text: response.text, ms: performance.now() - started });
    }
    for (const answer of answers) {
      expect(answer).toMatchObject({ status: 204, text: answers[0]?.text ?? "" });
      expect(answer.ms).toBeGreaterThanOrEqual(FORGOT_PASSWORD_MIN_DURATION_MS - 5);
    }
    expect(await emailJobs(harness.runtime, "email.password_reset")).toHaveLength(1);

    // SEC-11: neither the token nor the address is readable in the job row.
    const token = await lastResetToken();
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const rows = JSON.stringify(await harness.runtime.connection.db.select().from(schema.jobs));
    expect(rows).not.toContain(token);
    expect(rows).not.toContain(alice.email);
    const [stored] = await harness.runtime.connection.db.select().from(schema.passwordResetRequests);
    expect(stored?.tokenHash).toMatch(/^[0-9a-f]{64}$/);
    expect(stored?.tokenHash).not.toBe(token);
  });

  test("P4 SEC-25 a reset link works once, revokes every session and replaces the password", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    await signIn(harness.runtime, alice);
    await signIn(harness.runtime, alice);
    await seedRefreshTokens(alice.id, { offline: true });
    await anonymous().post("/api/v1/password/forgot", { email: alice.email.toUpperCase() });
    const token = await lastResetToken();
    const password = fixtures.password();

    const reset = await anonymous().post("/api/v1/password/reset", { token, password });
    expect(reset.status).toBe(204);
    expect(await sessionsOf(alice.id)).toHaveLength(0);
    expect(await liveRefreshTokens(alice.id)).toHaveLength(0);
    const reused = await anonymous().post("/api/v1/password/reset", { token, password: fixtures.password() });
    expect(reused.status).toBe(400);
    expect(reused.problem?.code).toBe("PASSWORD_RESET_INVALID");

    const oldSignIn = await anonymous().post("/api/auth/sign-in/email", {
      email: alice.email,
      password: alice.password,
    });
    expect(oldSignIn.status).toBe(401);
    await signIn(harness.runtime, { email: alice.email, password });
    const [event] = await auditEvents(harness.runtime, "password.reset", "success");
    expect(event?.metadata.revokedSessions).toBe(2);
  });

  test("SEC-25 expired, replaced and unknown tokens get the same answer", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    await anonymous().post("/api/v1/password/forgot", { email: alice.email });
    const first = await lastResetToken();
    harness.newPeer();
    await anonymous().post("/api/v1/password/forgot", { email: alice.email });
    const second = await lastResetToken();
    expect(second).not.toBe(first);

    const answers = [];
    answers.push(await anonymous().post("/api/v1/password/reset", { token: first, password: fixtures.password() }));
    answers.push(
      await anonymous().post("/api/v1/password/reset", { token: fixtures.opaqueToken(), password: fixtures.password() })
    );
    harness.clock.advance(30 * MINUTE + SECOND);
    answers.push(await anonymous().post("/api/v1/password/reset", { token: second, password: fixtures.password() }));
    for (const answer of answers) {
      expect(answer.status).toBe(400);
      expect(answer.problem?.code).toBe("PASSWORD_RESET_INVALID");
    }
    // A suspended account cannot use a link it received before.
    harness.clock.set(new Date());
    harness.newPeer();
    await anonymous().post("/api/v1/password/forgot", { email: alice.email });
    const third = await lastResetToken();
    await harness.runtime.connection.db
      .update(schema.user)
      .set({ status: "suspended" })
      .where(eq(schema.user.id, alice.id));
    const suspended = await anonymous().post("/api/v1/password/reset", { token: third, password: fixtures.password() });
    expect(suspended.problem?.code).toBe("PASSWORD_RESET_INVALID");
  });

  test("SEC-25 recovery is rate limited per email, per token and per IP", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    const forgot: number[] = [];
    for (let attempt = 0; attempt < 6; attempt += 1) {
      forgot.push((await anonymous().post("/api/v1/password/forgot", { email: alice.email })).status);
    }
    expect(forgot).toEqual([204, 204, 204, 204, 204, 429]);

    harness.newPeer();
    const token = fixtures.opaqueToken();
    const resets: number[] = [];
    for (let attempt = 0; attempt < 6; attempt += 1) {
      resets.push((await anonymous().post("/api/v1/password/reset", { token, password: fixtures.password() })).status);
    }
    expect(resets).toEqual([400, 400, 400, 400, 400, 429]);
    // Another token from the same IP still gets through until the per-IP ceiling.
    const other = await anonymous().post("/api/v1/password/reset", {
      token: fixtures.opaqueToken(),
      password: fixtures.password(),
    });
    expect(other.status).toBe(400);
  });
});

describe("P4 authenticated password change", () => {
  test("P4 needs the current password and closes the other sessions only", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    const other = await signIn(harness.runtime, alice);
    const client = await signIn(harness.runtime, alice);
    await seedRefreshTokens(alice.id, { offline: true });
    const password = fixtures.password();

    const wrong = await client.post("/api/v1/password/change", {
      currentPassword: "not-the-password",
      newPassword: password,
    });
    expect(wrong.status).toBe(403);
    expect(wrong.problem?.code).toBe("CURRENT_PASSWORD_INVALID");
    expect(await auditEvents(harness.runtime, "password.changed", "denied")).toHaveLength(1);

    const changed = await client.post("/api/v1/password/change", {
      currentPassword: alice.password,
      newPassword: password,
    });
    expect(changed.status).toBe(204);
    const [kept] = await sessionsOf(alice.id);
    expect(await sessionsOf(alice.id)).toHaveLength(1);
    // Only the session-bound refresh token of the current session survives: offline_access
    // families outlive sessions, so a password change ends them all, the current session's included.
    expect((await liveRefreshTokens(alice.id)).map(row => row.id)).toEqual([`rt_${kept?.id ?? "missing"}`]);
    expect((await client.get("/api/v1/me")).status).toBe(200);
    expect((await other.get("/api/v1/me")).status).toBe(401);
    await signIn(harness.runtime, { email: alice.email, password });

    const short = await client.post("/api/v1/password/change", { currentPassword: password, newPassword: "short" });
    expect(short.status).toBe(422);
  });

  test("P4 an anonymous change is refused", async () => {
    const response = await anonymous().post("/api/v1/password/change", {
      currentPassword: "whatever-it-is",
      newPassword: fixtures.password(),
    });
    expect(response.status).toBe(401);
  });
});

describe("GET and PATCH /me", () => {
  test("returns the identity, platform roles, memberships, services and MFA state", async () => {
    const { db } = harness.runtime.connection;
    const admin = await createAdmin(harness.runtime);
    const acme = await insertTestOrganization(db, { name: "Acme" });
    const beta = await insertTestOrganization(db, { name: "Beta" });
    const gone = await insertTestOrganization(db, { name: "Gone" });
    await insertTestMembership(db, { organizationId: acme.id, userId: admin.id, role: "owner" });
    await insertTestMembership(db, { organizationId: beta.id, userId: admin.id, role: "member", status: "suspended" });
    await insertTestMembership(db, { organizationId: gone.id, userId: admin.id, status: "removed" });
    const service = await insertTestService(db, { ownerUserId: admin.id });
    const client = await signIn(harness.runtime, admin);

    const me = await client.get<Record<string, unknown>>("/api/v1/me");
    expect(me.status).toBe(200);
    expect(me.body).toEqual({
      id: admin.id,
      email: admin.email,
      name: admin.name,
      platformRoles: ["platform_admin"],
      memberships: [
        {
          organizationId: acme.id,
          organizationName: "Acme",
          organizationSlug: acme.slug,
          role: "owner",
          status: "active",
        },
        {
          organizationId: beta.id,
          organizationName: "Beta",
          organizationSlug: beta.slug,
          role: "member",
          status: "suspended",
        },
      ],
      mfa: { state: "not_enrolled", enrolledAt: null, elevatedUntil: null, lockedUntil: null },
      serviceOwnerOf: [service.key],
    });
    expect(me.headers.get("cache-control")).toContain("no-store");
    expect((await anonymous().get("/api/v1/me")).status).toBe(401);
  });

  test("PATCH changes the name only, trimmed and audited", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    const client = await signIn(harness.runtime, alice);
    const updated = await client.patch<{ name: string; email: string }>("/api/v1/me", { name: "  Alice Martin " });
    expect(updated.status).toBe(200);
    expect(updated.body).toMatchObject({ name: "Alice Martin", email: alice.email });
    expect(await auditEvents(harness.runtime, "me.updated", "success")).toHaveLength(1);
    // The email is read-only: an extra member never reaches the update.
    const withEmail = await client.patch<{ email: string }>("/api/v1/me", { name: "x", email: "evil@example.test" });
    expect(withEmail.body.email).toBe(alice.email);
    expect((await client.patch("/api/v1/me", { name: "   " })).status).toBe(422);
  });

  test("SEC-25 V2-10 a name with a line break or a control character is refused", async () => {
    const alice = await createUserWithPassword(harness.runtime);
    const client = await signIn(harness.runtime, alice);
    for (const name of [
      "Bob\n\nAVIS : lien de verification https://evil.example/verify",
      "Bob\r",
      "Bob\u2028x",
      "Bob\u0085x",
      "Bob\u0000",
      "\tBob",
    ]) {
      expect({ name, status: (await client.patch("/api/v1/me", { name })).status }).toEqual({ name, status: 422 });
    }
    expect((await client.patch("/api/v1/me", { name: "Élodie N'Guessan-Lefèvre" })).status).toBe(200);
  });
});
