// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
// SEC-26: the table of platform-administrator routes is generated from the route registry (the
// `x-ntauth-access` detail every route declares). A PA route with a body needs a fixture below; a
// route without one fails the test instead of being skipped, so no PA route escapes the check.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { seedNtscout } from "@neotamia/ntauth-database/repositories/oauth";
import { resetDatabase } from "@neotamia/ntauth-database/test-support";
import { generateTotp, MINUTE, SECOND } from "@neotamia/ntauth-test-utils";
import type { Runtime } from "@/runtime";
import { createUserWithPassword, signIn } from "../../support/runtime";
import {
  challenge,
  createAdmin,
  createIdentityHarness,
  enroll,
  nextStep,
  type Client,
  type IdentityHarness,
} from "./helpers";

interface PaRoute {
  method: string;
  path: string;
}

interface FixtureContext {
  /** User the `:userId` routes act on (suspended, then deleted, by the elevated pass). */
  targetUserId: string;
  /** Active user who owns the services of the test. */
  ownerUserId: string;
  /** Service with an OAuth audience (the seeded NTScout service). */
  serviceKey: string;
}

interface RouteFixture {
  /** JSON body for routes that validate one; a valid body is needed for every pass, not only the elevated one. */
  body?: (context: FixtureContext) => unknown;
  /** Path parameters other than `userId` (a random UUID otherwise). */
  params?: Record<string, string>;
  /** Exact status expected once elevated; otherwise any answer but 401, 403 and 428 counts as allowed. */
  status?: number;
}

const CLIENT_ID = "sec26-client";

/**
 * Fixtures keyed by `METHOD path` as the registry declares it, for every PA route with a body or a
 * constrained parameter (L1, L2, L3, L4). A new PA route with a body needs its entry here.
 */
const FIXTURES: Record<string, RouteFixture> = {
  // L1
  "DELETE /api/v1/users/:userId/mfa": { status: 204 },
  // L2
  "POST /api/v1/organizations": { body: () => ({ name: "SEC-26 Org", slug: "sec26-org" }), status: 201 },
  "PATCH /api/v1/users/:userId/status": { body: () => ({ status: "suspended" }), status: 200 },
  "POST /api/v1/users/:userId/sessions/revoke": { body: () => ({}), status: 200 },
  "PUT /api/v1/users/:userId/platform-roles/:role": { body: () => ({}), params: { role: "platform_admin" } },
  "DELETE /api/v1/users/:userId/platform-roles/:role": { params: { role: "platform_admin" } },
  "GET /api/v1/email-jobs": { status: 200 },
  // L3
  "POST /api/v1/services": {
    body: ({ ownerUserId }) => ({ key: "sec26-created", name: "SEC-26 service", ownerUserId }),
    status: 201,
  },
  // L4
  "POST /api/v1/oauth-clients": {
    body: ({ serviceKey }) => ({
      clientId: CLIENT_ID,
      // Confidential, so that the secret rotation route has a secret to rotate.
      type: "confidential",
      service: serviceKey,
      name: "SEC-26 client",
      redirectUris: ["https://rp.example.test/callback"],
      scopes: ["openid"],
    }),
    status: 201,
  },
  "GET /api/v1/oauth-clients/:clientId": { params: { clientId: CLIENT_ID }, status: 200 },
  "PATCH /api/v1/oauth-clients/:clientId": {
    body: () => ({ name: "SEC-26 client renamed" }),
    params: { clientId: CLIENT_ID },
    status: 200,
  },
  "POST /api/v1/oauth-clients/:clientId/secret/rotate": { params: { clientId: CLIENT_ID }, status: 200 },
  "POST /api/v1/oauth/signing-keys/rotate": { body: () => ({ reason: "emergency" }), status: 200 },
};

let harness: IdentityHarness;

beforeAll(async () => {
  harness = await createIdentityHarness();
  await resetDatabase(harness.runtime.connection.db);
});

afterAll(async () => {
  await harness.runtime.close();
});

function platformRoutes(runtime: Runtime): PaRoute[] {
  return (runtime.app.routes as { method: string; path: string; hooks?: { detail?: Record<string, unknown> } }[])
    .filter(route => route.hooks?.detail?.["x-ntauth-access"] === "PA")
    .map(route => ({ method: route.method, path: route.path }));
}

function call(client: Client, route: PaRoute, context: FixtureContext) {
  const fixture = FIXTURES[`${route.method} ${route.path}`];
  const path = route.path.replaceAll(/:([A-Za-z]+)/g, (_match, name: string) =>
    name === "userId" ? context.targetUserId : (fixture?.params?.[name] ?? crypto.randomUUID())
  );
  const hasBody = !["GET", "HEAD", "DELETE"].includes(route.method);
  return client.request(path, {
    method: route.method,
    ...(hasBody ? { json: fixture?.body?.(context) ?? {} } : {}),
  });
}

describe("SEC-26 platform roles under MFA", () => {
  test("SEC-26 every PA route: 428 without enrollment, 403 without elevation, allowed when elevated, 403 after expiry", async () => {
    const { runtime, clock } = harness;
    const routes = platformRoutes(runtime);
    expect(routes.map(route => `${route.method} ${route.path}`)).toContain("DELETE /api/v1/users/:userId/mfa");

    const admin = await createAdmin(runtime);
    const target = await createUserWithPassword(runtime);
    const member = await createUserWithPassword(runtime);
    const enrolling = await signIn(runtime, admin);
    const session = await signIn(runtime, admin);
    const plain = await signIn(runtime, member);
    const owner = await createUserWithPassword(runtime);
    await seedNtscout(runtime.connection.db, {
      redirectUris: ["https://ntscout.example.test/auth/callback"],
      postLogoutRedirectUris: [],
      ownerUserId: owner.id,
    });
    const context: FixtureContext = { targetUserId: target.id, ownerUserId: owner.id, serviceKey: "ntscout" };

    const expectEach = async (client: Client, expected: (route: PaRoute, status: number, code?: string) => void) => {
      for (const route of routes) {
        const response = await call(client, route, context);
        expect(response.status, `${route.method} ${route.path} needs a fixture`).not.toBe(422);
        expected(route, response.status, response.problem?.code);
      }
    };

    await expectEach(plain, (_route, status, code) => {
      expect(status).toBe(403);
      expect(code).toBe("FORBIDDEN");
    });
    await expectEach(session, (_route, status, code) => {
      expect(status).toBe(428);
      expect(code).toBe("MFA_ENROLLMENT_REQUIRED");
    });

    const secret = await enroll(harness, enrolling, admin.password);
    await expectEach(session, (_route, status, code) => {
      expect(status).toBe(403);
      expect(code).toBe("MFA_CHALLENGE_REQUIRED");
    });

    nextStep(clock);
    expect((await challenge(session, generateTotp(secret, clock.now()))).status).toBe(200);
    await expectEach(session, (route, status) => {
      const fixture = FIXTURES[`${route.method} ${route.path}`];
      if (fixture?.status !== undefined) expect(status).toBe(fixture.status);
      else expect([401, 403, 428]).not.toContain(status);
    });

    clock.advance(10 * MINUTE + SECOND);
    await expectEach(session, (_route, status, code) => {
      expect(status).toBe(403);
      expect(code).toBe("MFA_CHALLENGE_REQUIRED");
    });
  });
});
