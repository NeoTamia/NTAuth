// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createDatabase, DomainError, schema } from "@neotamia/ntauth-database";
import {
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestOrganization,
  insertTestService,
  resetDatabase,
  setTestSessionElevation,
} from "@neotamia/ntauth-database/test-support";
import { createTestClock, MINUTE, SECOND } from "@neotamia/ntauth-test-utils";
import { symmetricEncrypt } from "better-auth/crypto";
import { eq, sql } from "drizzle-orm";
import { assertSigningKeysDecryptable, createAuth } from "@/auth/better-auth";
import { createGuards } from "@/http/guards";
import type { Runtime } from "@/runtime";
import { TEST_ISSUER, TEST_ORIGIN, testApiEnv } from "../support/env";
import { browser, createTestRuntime, createUserWithPassword, signIn } from "../support/runtime";

const clock = createTestClock(new Date());
let runtime: Runtime;
const CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

beforeAll(async () => {
  runtime = await createTestRuntime({ overrides: { clock } });
});

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(runtime.connection.db);
  clock.set(new Date());
});

async function codeOf(work: Promise<unknown>): Promise<string> {
  try {
    await work;
    return "ok";
  } catch (error) {
    if (error instanceof DomainError) return error.code;
    throw error;
  }
}

function requestWith(client: ReturnType<typeof browser>): Request {
  return new Request(`${TEST_ORIGIN}/api/v1/probe`, {
    headers: { cookie: [...client.cookies].map(([name, value]) => `${name}=${value}`).join("; ") },
  });
}

describe("Better Auth core (S6)", () => {
  test("signs in with email and password, stores no IP and only the browser family", async () => {
    const alice = await createUserWithPassword(runtime);
    const client = browser(runtime);
    const response = await client.post(
      "/api/auth/sign-in/email",
      { email: alice.email, password: alice.password },
      {
        headers: { "user-agent": CHROME, "x-forwarded-for": "198.51.100.4" },
      }
    );
    expect(response.status).toBe(200);
    const session = await client.get<{ user: { id: string } }>("/api/auth/get-session");
    expect(session.body.user.id).toBe(alice.id);
    const [row] = await runtime.connection.db.select().from(schema.session).where(eq(schema.session.userId, alice.id));
    expect(row?.ipAddress).toBeNull();
    expect(row?.userAgent).toBe("Chrome");
  });

  test("SEC-17 and SEC-24 suspended or unverified accounts get the wrong-password answer", async () => {
    const alice = await createUserWithPassword(runtime);
    const wrong = await browser(runtime).post("/api/auth/sign-in/email", {
      email: alice.email,
      password: "not-the-password",
    });
    for (const update of [{ status: "suspended" as const }, { status: "active" as const, emailVerified: false }]) {
      await runtime.connection.db.update(schema.user).set(update).where(eq(schema.user.id, alice.id));
      const refused = await browser(runtime).post("/api/auth/sign-in/email", {
        email: alice.email,
        password: alice.password,
      });
      expect(refused.status).toBe(wrong.status);
      expect(refused.body).toEqual(wrong.body);
    }
    expect(await runtime.connection.db.$count(schema.session)).toBe(0);
  });

  test("SEC-23 sign-out revokes the session for the next request", async () => {
    const alice = await createUserWithPassword(runtime);
    const client = await signIn(runtime, alice);
    const cookie = [...client.cookies].map(([name, value]) => `${name}=${value}`).join("; ");
    expect((await client.post("/api/auth/sign-out", {})).status).toBe(200);
    const replay = await runtime.app.handle(
      new Request(`${TEST_ORIGIN}/api/auth/get-session`, { headers: { cookie } })
    );
    expect(await replay.json()).toBeNull();
  });

  test("SEC-23 production cookies are __Secure-, Secure, HttpOnly and SameSite=Lax", async () => {
    const production = await createTestRuntime({ env: { NODE_ENV: "production" }, reset: false });
    try {
      const alice = await createUserWithPassword(production);
      const response = await production.app.handle(
        new Request(`${TEST_ORIGIN}/api/auth/sign-in/email`, {
          method: "POST",
          headers: { origin: TEST_ORIGIN, "content-type": "application/json" },
          body: JSON.stringify({ email: alice.email, password: alice.password }),
        })
      );
      const cookie = response.headers.getSetCookie().find(value => value.includes("session_token")) ?? "";
      expect(cookie).toStartWith("__Secure-");
      expect(cookie).toMatch(/;\s*Secure/i);
      expect(cookie).toMatch(/;\s*HttpOnly/i);
      expect(cookie).toMatch(/;\s*SameSite=Lax/i);
    } finally {
      await production.close();
    }
  });
});

describe("guards", () => {
  test("SEC-26 platform routes need enrollment (428), then an elevation (403), which expires", async () => {
    const admin = await createUserWithPassword(runtime);
    await grantTestPlatformAdmin(runtime.connection.db, admin.id);
    const client = await signIn(runtime, admin);
    const guards = createGuards({ auth: runtime.auth, db: runtime.connection.db, clock });
    const request = () => requestWith(client);
    expect(await codeOf(guards.requirePlatformAdmin(request()))).toBe("MFA_ENROLLMENT_REQUIRED");
    await runtime.connection.db.insert(schema.mfaEnrollments).values({
      userId: admin.id,
      encryptedSecret: "v1:AAAAAAAAAAAAAAAA:AAAA",
      verifiedAt: clock.now(),
    });
    expect(await codeOf(guards.requirePlatformAdmin(request()))).toBe("MFA_CHALLENGE_REQUIRED");
    expect(await codeOf(guards.requirePlatformAdmin(request(), { elevated: false }))).toBe("ok");
    const [session] = await runtime.connection.db
      .select()
      .from(schema.session)
      .where(eq(schema.session.userId, admin.id));
    await setTestSessionElevation(runtime.connection.db, session!.id, new Date(clock.now().getTime() + 10 * MINUTE));
    expect(await codeOf(guards.requirePlatformAdmin(request()))).toBe("ok");
    clock.advance(10 * MINUTE + SECOND);
    expect(await codeOf(guards.requirePlatformAdmin(request()))).toBe("MFA_CHALLENGE_REQUIRED");
  });

  test("organization roles: 404 for outsiders, 403 below the role, elevated platform admins pass", async () => {
    const db = runtime.connection.db;
    const guards = createGuards({ auth: runtime.auth, db, clock });
    const acme = await insertTestOrganization(db);
    const other = await insertTestOrganization(db);
    const owner = await createUserWithPassword(runtime);
    const member = await createUserWithPassword(runtime);
    const outsider = await createUserWithPassword(runtime);
    const admin = await createUserWithPassword(runtime);
    await insertTestMembership(db, { organizationId: acme.id, userId: owner.id, role: "owner" });
    await insertTestMembership(db, { organizationId: acme.id, userId: member.id, role: "member" });
    await grantTestPlatformAdmin(db, admin.id);
    await db
      .insert(schema.mfaEnrollments)
      .values({ userId: admin.id, encryptedSecret: "v1:AAAAAAAAAAAAAAAA:AAAA", verifiedAt: clock.now() });

    const ownerRequest = requestWith(await signIn(runtime, owner));
    expect((await guards.requireOrgRole(ownerRequest, acme.id, "admin")).via).toBe("membership");
    expect(await codeOf(guards.requireOrgRole(requestWith(await signIn(runtime, member)), acme.id, "admin"))).toBe(
      "FORBIDDEN"
    );
    expect(await codeOf(guards.requireOrgRole(requestWith(await signIn(runtime, outsider)), acme.id, "member"))).toBe(
      "NOT_FOUND"
    );
    expect(await codeOf(guards.requireOrgRole(ownerRequest, other.id, "member"))).toBe("NOT_FOUND");
    expect(await codeOf(guards.requireOrgRole(ownerRequest, crypto.randomUUID(), "member"))).toBe("NOT_FOUND");

    const adminClient = await signIn(runtime, admin);
    expect(await codeOf(guards.requireOrgRole(requestWith(adminClient), acme.id, "owner"))).toBe(
      "MFA_CHALLENGE_REQUIRED"
    );
    const [session] = await db.select().from(schema.session).where(eq(schema.session.userId, admin.id));
    await setTestSessionElevation(db, session!.id, new Date(clock.now().getTime() + MINUTE));
    expect((await guards.requireOrgRole(requestWith(adminClient), acme.id, "owner")).via).toBe("platform_admin");
  });

  test("service owners manage their service, others get 403 or 404", async () => {
    const db = runtime.connection.db;
    const guards = createGuards({ auth: runtime.auth, db, clock });
    const owner = await createUserWithPassword(runtime);
    const stranger = await createUserWithPassword(runtime);
    await insertTestService(db, { key: "ntscout", ownerUserId: owner.id });
    expect((await guards.requireServiceOwner(requestWith(await signIn(runtime, owner)), "ntscout")).via).toBe("owner");
    const strangerRequest = requestWith(await signIn(runtime, stranger));
    expect(await codeOf(guards.requireServiceOwner(strangerRequest, "ntscout"))).toBe("FORBIDDEN");
    expect(await codeOf(guards.requireServiceOwner(strangerRequest, "unknown"))).toBe("NOT_FOUND");
  });

  test("a session of a user suspended after sign-in is refused by the guards", async () => {
    const alice = await createUserWithPassword(runtime);
    const client = await signIn(runtime, alice);
    const guards = createGuards({ auth: runtime.auth, db: runtime.connection.db, clock });
    expect(await codeOf(guards.requireSession(requestWith(client)))).toBe("ok");
    await runtime.connection.db.update(schema.user).set({ status: "suspended" }).where(eq(schema.user.id, alice.id));
    expect(await codeOf(guards.requireSession(requestWith(client)))).toBe("AUTHENTICATION_REQUIRED");
  });

  test("SEC-28 an unreachable database answers 503 NOT_READY, not a sign-in prompt, and grants nothing", async () => {
    const alice = await createUserWithPassword(runtime);
    const client = await signIn(runtime, alice);
    // Nothing listens on port 1: every query fails at once with ECONNREFUSED, as with PostgreSQL stopped.
    const unreachable = createDatabase(`postgres://ntauth:ntauth@127.0.0.1:1/ntauth_test`, { max: 1 });
    try {
      const deadAuth = createAuth({
        db: unreachable.db,
        authBaseUrl: TEST_ISSUER,
        secrets: (await testApiEnv()).betterAuthSecrets,
        trustedOrigins: [TEST_ORIGIN],
        production: false,
      });
      // Better Auth cannot read the session, then the guard cannot re-read the user.
      for (const guards of [
        createGuards({ auth: deadAuth, db: unreachable.db, clock }),
        createGuards({ auth: runtime.auth, db: unreachable.db, clock }),
      ]) {
        expect(await codeOf(guards.requireSession(requestWith(client)))).toBe("NOT_READY");
        expect(await codeOf(guards.requirePlatformAdmin(requestWith(client)))).toBe("NOT_READY");
        // Without a session cookie there is nothing to read: still a sign-in prompt.
        expect(await codeOf(guards.requireSession(new Request(`${TEST_ORIGIN}/api/v1/probe`)))).toBe(
          "AUTHENTICATION_REQUIRED"
        );
      }
    } finally {
      await unreachable.client.end({ timeout: 1 });
    }
  });
});

describe("SEC-15 signing keys and BETTER_AUTH_SECRETS", () => {
  test("SEC-15 startup refuses a secret list that cannot decrypt a stored signing key", async () => {
    const db = runtime.connection.db;
    const secretA = { version: 1, value: Buffer.alloc(32, 1).toString("base64") };
    const secretB = { version: 2, value: Buffer.alloc(32, 2).toString("base64") };
    const build = (secrets: { version: number; value: string }[]) =>
      createAuth({ db, authBaseUrl: TEST_ISSUER, secrets, trustedOrigins: [TEST_ORIGIN], production: false });
    const underA = build([secretA]);
    const encrypted = await symmetricEncrypt({ key: (await underA.$context).secretConfig, data: '{"kty":"EC"}' });
    await db
      .insert(schema.jwks)
      .values({ id: "key-a", publicKey: "{}", privateKey: JSON.stringify(encrypted), alg: "ES256" });
    await assertSigningKeysDecryptable(underA, db);
    await assertSigningKeysDecryptable(build([secretB, secretA]), db);
    await expect(assertSigningKeysDecryptable(build([secretB]), db)).rejects.toThrow("key-a cannot be decrypted");
    await db.execute(sql`delete from jwks`);
  });

  test("SEC-15 the test environment never relies on BETTER_AUTH_SECRET", async () => {
    expect((await testApiEnv()).betterAuthSecrets.length).toBeGreaterThan(0);
    expect(process.env.BETTER_AUTH_SECRET).toBeUndefined();
  });
});
