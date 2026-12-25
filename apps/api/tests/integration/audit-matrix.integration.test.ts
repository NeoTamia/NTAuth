// oxlint-disable eslint/no-await-in-loop -- fixtures and requests run one after another on purpose.
// SEC-27: the matrix of state-changing routes is generated from the route registry. Every
// `POST`, `PUT`, `PATCH` and `DELETE` route of `/api/v1` records exactly one `success` event with the
// server request ID, and a refused caller of a guarded route exactly one `denied` event. A `POST`
// that only reads declares `x-ntauth-audit: none` in its `detail` and must then record nothing. A
// route without a fixture below fails the test instead of being skipped, so no mutation escapes.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createKeyring, decryptEmailPayload, schema } from "@neotamia/ntauth-database";
import { grantTestPlatformAdmin, insertTestMembership, insertTestUser } from "@neotamia/ntauth-database/test-support";
import { createTestClock, fixtures, generateTotp, type TestHttpClient } from "@neotamia/ntauth-test-utils";
import { desc, eq } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { browser, createUserWithPassword, signIn } from "../support/runtime";
import {
  authorizationUrl,
  createOAuthRuntime,
  elevatedAdmin,
  nextLocation,
  prepareOAuthWorld,
  runAuthorization,
  type OAuthFixture,
} from "./oauth/support";

interface Route {
  method: string;
  path: string;
  access: string;
  /** False for a read-only `POST` marked `x-ntauth-audit: none`. */
  audited: boolean;
}

interface Call {
  client: TestHttpClient;
  path: string;
  body?: unknown;
}

interface MutationFixture {
  /** The one action the successful call records; `null` for a route marked `x-ntauth-audit: none`. */
  action: string | null;
  /** Creates what the call needs and returns it; runs once per route. */
  arrange: () => Promise<Call>;
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Guarded routes whose refusal must be audited: a plain member of Acme is refused on each. */
const GUARDED_ACCESS = new Set(["PA", "Org:admin", "SvcOwner"]);

const keys = fixtures.keyEntry("v1");
const keyring = createKeyring(keys);
const clock = createTestClock(new Date());
const runtime = await createOAuthRuntime({ env: { DATA_ENCRYPTION_KEYS: keys }, overrides: { clock } });
const db = runtime.connection.db;

let world: OAuthFixture;
/** Elevated platform administrator, owner of the NTScout service. */
let admin: TestHttpClient;
/** Owner of Acme. */
let owner: TestHttpClient;
/** Member of Acme without any other right: the refused caller. */
let plain: TestHttpClient;
let sequence = 0;

const READ_DOCUMENT = {
  version: "2026-01-01",
  statements: [{ effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] }],
};

function mutationRoutes(app: Runtime["app"]): Route[] {
  return (app.routes as { method: string; path: string; hooks?: { detail?: Record<string, unknown> } }[])
    .filter(route => MUTATING_METHODS.has(route.method) && route.path.startsWith("/api/v1/"))
    .map(route => ({
      method: route.method,
      path: route.path,
      access: String(route.hooks?.detail?.["x-ntauth-access"]),
      audited: route.hooks?.detail?.["x-ntauth-audit"] !== "none",
    }));
}

const unique = (prefix: string) => `${prefix}-${(sequence += 1)}-${crypto.randomUUID().slice(0, 8)}`;

/** A signed-in member of Acme (or of `organizationId`). */
async function member(organizationId = world.acme.id) {
  const user = await createUserWithPassword(runtime);
  await insertTestMembership(db, { organizationId, userId: user.id, role: "member" });
  return { user, client: await signIn(runtime, user) };
}

async function expectOk<T>(response: Promise<{ status: number; body: T; text: string }>): Promise<T> {
  const result = await response;
  if (result.status < 200 || result.status >= 300) {
    throw new Error(`fixture call answered ${result.status}: ${result.text}`);
  }
  return result.body;
}

async function lastEmailSecret() {
  const [job] = await db.select().from(schema.jobs).orderBy(desc(schema.jobs.createdAt)).limit(1);
  if (!job?.encryptedPayload) throw new Error("No email in the outbox");
  return decryptEmailPayload(keyring, job.encryptedPayload);
}

const tokenOf = (url: string) => new URL(url).hash.replace(/^#token=/, "");

/** Starts an MFA enrollment through the API; returns the plain secret. */
async function startEnrollment(client: TestHttpClient, password: string): Promise<string> {
  return (await expectOk(client.post<{ secret: string }>("/api/v1/mfa/enrollment", { password }))).secret;
}

async function createGroup(): Promise<string> {
  return (
    await expectOk(
      owner.post<{ id: string }>(`/api/v1/organizations/${world.acme.id}/groups`, { name: unique("Group") })
    )
  ).id;
}

async function createPolicy(): Promise<string> {
  const body = { service: "ntscout", name: unique("Policy"), document: READ_DOCUMENT };
  return (await expectOk(owner.post<{ id: string }>(`/api/v1/organizations/${world.acme.id}/policies`, body))).id;
}

async function createGrant(): Promise<string> {
  const { user } = await member();
  const body = { service: "ntscout", userId: user.id };
  return (await expectOk(owner.post<{ id: string }>(`/api/v1/organizations/${world.acme.id}/service-grants`, body))).id;
}

/** Invites a new address to Acme and returns the token of its email. */
async function invitationToken(): Promise<string> {
  const body = { email: `${unique("invitee")}@example.test`, role: "member" };
  await expectOk(owner.post(`/api/v1/organizations/${world.acme.id}/invitations`, body));
  return tokenOf(((await lastEmailSecret()).variables as { acceptUrl: string }).acceptUrl);
}

/** Signs Alice in and starts an authorization; she holds an NTScout grant in Acme and Beta, so it stops at the selection page. */
async function pendingAuthorization(): Promise<{ client: TestHttpClient; oauthQuery: string }> {
  const client = await signIn(runtime, world.alice);
  const next = nextLocation(await client.get((await authorizationUrl()).url));
  if (next.pathname !== "/select-organization") throw new Error(`unexpected page ${next.pathname}`);
  return { client, oauthQuery: next.search.slice(1) };
}

async function createOAuthClient(): Promise<string> {
  const clientId = unique("sec27");
  await expectOk(
    admin.post("/api/v1/oauth-clients", {
      clientId,
      type: "confidential",
      service: "ntscout",
      name: "SEC-27 client",
      redirectUris: ["https://rp.example.test/callback"],
      scopes: ["openid"],
    })
  );
  return clientId;
}

/** Fixtures keyed by `METHOD path` as the registry declares it. A new mutation route needs its entry here. */
const FIXTURES: Record<string, MutationFixture> = {
  // L1
  "PATCH /api/v1/me": {
    action: "me.updated",
    arrange: async () => ({ client: (await member()).client, path: "/api/v1/me", body: { name: "Renamed" } }),
  },
  "POST /api/v1/password/forgot": {
    action: "password.reset_requested",
    arrange: async () => {
      const user = await createUserWithPassword(runtime);
      return { client: browser(runtime), path: "/api/v1/password/forgot", body: { email: user.email } };
    },
  },
  "POST /api/v1/password/reset": {
    action: "password.reset",
    arrange: async () => {
      const user = await createUserWithPassword(runtime);
      await expectOk(browser(runtime).post("/api/v1/password/forgot", { email: user.email }));
      const { resetUrl } = (await lastEmailSecret()).variables as { resetUrl: string };
      const body = { token: tokenOf(resetUrl), password: fixtures.password() };
      return { client: browser(runtime), path: "/api/v1/password/reset", body };
    },
  },
  "POST /api/v1/password/change": {
    action: "password.changed",
    arrange: async () => {
      const user = await createUserWithPassword(runtime);
      const body = { currentPassword: user.password, newPassword: fixtures.password() };
      return { client: await signIn(runtime, user), path: "/api/v1/password/change", body };
    },
  },
  "POST /api/v1/mfa/enrollment": {
    action: "mfa.enrollment.started",
    arrange: async () => {
      const user = await createUserWithPassword(runtime);
      return { client: await signIn(runtime, user), path: "/api/v1/mfa/enrollment", body: { password: user.password } };
    },
  },
  "POST /api/v1/mfa/enrollment/verify": {
    action: "mfa.enrollment.verified",
    arrange: async () => {
      const user = await createUserWithPassword(runtime);
      const client = await signIn(runtime, user);
      const secret = await startEnrollment(client, user.password);
      return { client, path: "/api/v1/mfa/enrollment/verify", body: { code: generateTotp(secret, clock.now()) } };
    },
  },
  "POST /api/v1/mfa/challenge": {
    action: "mfa.challenge",
    arrange: async () => {
      const user = await createUserWithPassword(runtime);
      const client = await signIn(runtime, user);
      const secret = await startEnrollment(client, user.password);
      await expectOk(client.post("/api/v1/mfa/enrollment/verify", { code: generateTotp(secret, clock.now()) }));
      // The next step, so the challenge code is not a replay of the verification code.
      clock.advance(30_000);
      return { client, path: "/api/v1/mfa/challenge", body: { code: generateTotp(secret, clock.now()) } };
    },
  },
  "DELETE /api/v1/users/:userId/mfa": {
    action: "mfa.reset",
    arrange: async () => {
      const target = await insertTestUser(db);
      await db
        .insert(schema.mfaEnrollments)
        .values({ userId: target.id, encryptedSecret: "v1:test:test", verifiedAt: clock.now() });
      return { client: admin, path: `/api/v1/users/${target.id}/mfa` };
    },
  },
  // L2
  "POST /api/v1/organizations": {
    action: "organization.created",
    arrange: async () => {
      const slug = unique("org");
      return { client: admin, path: "/api/v1/organizations", body: { name: "SEC-27 Org", slug } };
    },
  },
  "PATCH /api/v1/organizations/:orgId": {
    action: "organization.updated",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/organizations/${world.acme.id}`,
      body: { name: unique("Acme") },
    }),
  },
  "PATCH /api/v1/organizations/:orgId/members/:userId": {
    action: "member.role_changed",
    arrange: async () => {
      const { user } = await member();
      return {
        client: owner,
        path: `/api/v1/organizations/${world.acme.id}/members/${user.id}`,
        body: { role: "admin" },
      };
    },
  },
  "DELETE /api/v1/organizations/:orgId/members/:userId": {
    action: "member.removed",
    arrange: async () => {
      const { user } = await member();
      return { client: owner, path: `/api/v1/organizations/${world.acme.id}/members/${user.id}` };
    },
  },
  "POST /api/v1/organizations/:orgId/invitations": {
    action: "invitation.created",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/organizations/${world.acme.id}/invitations`,
      body: { email: `${unique("invitee")}@example.test`, role: "member" },
    }),
  },
  "DELETE /api/v1/invitations/:invitationId": {
    action: "invitation.cancelled",
    arrange: async () => {
      const body = { email: `${unique("invitee")}@example.test`, role: "member" };
      const { id } = await expectOk(
        owner.post<{ id: string }>(`/api/v1/organizations/${world.acme.id}/invitations`, body)
      );
      return { client: owner, path: `/api/v1/invitations/${id}` };
    },
  },
  "POST /api/v1/invitations/preview": {
    action: null,
    arrange: async () => ({
      client: browser(runtime),
      path: "/api/v1/invitations/preview",
      body: { token: await invitationToken() },
    }),
  },
  "POST /api/v1/invitations/accept": {
    action: "invitation.accepted",
    arrange: async () => ({
      client: browser(runtime),
      path: "/api/v1/invitations/accept",
      body: { token: await invitationToken(), name: "Invited", password: fixtures.password() },
    }),
  },
  "PATCH /api/v1/users/:userId/status": {
    action: "user.status_changed",
    arrange: async () => {
      const target = await insertTestUser(db);
      return { client: admin, path: `/api/v1/users/${target.id}/status`, body: { status: "suspended" } };
    },
  },
  "DELETE /api/v1/users/:userId": {
    action: "user.deleted",
    arrange: async () => ({ client: admin, path: `/api/v1/users/${(await insertTestUser(db)).id}` }),
  },
  "POST /api/v1/users/:userId/sessions/revoke": {
    action: "user.sessions_revoked",
    arrange: async () => {
      const target = await createUserWithPassword(runtime);
      await signIn(runtime, target);
      return { client: admin, path: `/api/v1/users/${target.id}/sessions/revoke`, body: {} };
    },
  },
  "PUT /api/v1/users/:userId/platform-roles/:role": {
    action: "platform_role.granted",
    arrange: async () => ({
      client: admin,
      path: `/api/v1/users/${(await insertTestUser(db)).id}/platform-roles/platform_admin`,
      body: {},
    }),
  },
  "DELETE /api/v1/users/:userId/platform-roles/:role": {
    action: "platform_role.revoked",
    arrange: async () => {
      const target = await insertTestUser(db);
      await grantTestPlatformAdmin(db, target.id);
      return { client: admin, path: `/api/v1/users/${target.id}/platform-roles/platform_admin` };
    },
  },
  // L3
  "POST /api/v1/services": {
    action: "service.created",
    arrange: async () => ({
      client: admin,
      path: "/api/v1/services",
      body: { key: unique("svc"), name: "SEC-27 service", ownerUserId: world.admin.id },
    }),
  },
  "PATCH /api/v1/services/:serviceKey": {
    action: "service.updated",
    arrange: async () => ({ client: admin, path: "/api/v1/services/ntscout", body: { name: unique("NTScout") } }),
  },
  "POST /api/v1/services/:serviceKey/catalog": {
    action: "catalog.entry.created",
    arrange: async () => ({
      client: admin,
      path: "/api/v1/services/ntscout/catalog",
      body: { kind: "action", identifier: `ntscout:report:${unique("verb")}` },
    }),
  },
  "PATCH /api/v1/catalog-entries/:entryId": {
    action: "catalog.entry.updated",
    arrange: async () => {
      const body = { kind: "resource", identifier: `ntscout:report:${unique("item")}` };
      const { id } = await expectOk(admin.post<{ id: string }>("/api/v1/services/ntscout/catalog", body));
      return { client: admin, path: `/api/v1/catalog-entries/${id}`, body: { description: "Updated" } };
    },
  },
  "POST /api/v1/organizations/:orgId/service-grants": {
    action: "service_grant.created",
    arrange: async () => {
      const { user } = await member();
      return {
        client: owner,
        path: `/api/v1/organizations/${world.acme.id}/service-grants`,
        body: { service: "ntscout", userId: user.id },
      };
    },
  },
  "PATCH /api/v1/service-grants/:grantId": {
    action: "service_grant.updated",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/service-grants/${await createGrant()}`,
      body: { status: "inactive" },
    }),
  },
  "DELETE /api/v1/service-grants/:grantId": {
    action: "service_grant.revoked",
    arrange: async () => ({ client: owner, path: `/api/v1/service-grants/${await createGrant()}` }),
  },
  "POST /api/v1/organizations/:orgId/groups": {
    action: "iam.group.created",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/organizations/${world.acme.id}/groups`,
      body: { name: unique("Group") },
    }),
  },
  "PATCH /api/v1/groups/:groupId": {
    action: "iam.group.updated",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/groups/${await createGroup()}`,
      body: { name: unique("Renamed") },
    }),
  },
  "DELETE /api/v1/groups/:groupId": {
    action: "iam.group.deleted",
    arrange: async () => ({ client: owner, path: `/api/v1/groups/${await createGroup()}` }),
  },
  "PUT /api/v1/groups/:groupId/members/:userId": {
    action: "iam.group.member_added",
    arrange: async () => {
      const { user } = await member();
      return { client: owner, path: `/api/v1/groups/${await createGroup()}/members/${user.id}`, body: {} };
    },
  },
  "DELETE /api/v1/groups/:groupId/members/:userId": {
    action: "iam.group.member_removed",
    arrange: async () => {
      const { user } = await member();
      const groupId = await createGroup();
      await expectOk(owner.request(`/api/v1/groups/${groupId}/members/${user.id}`, { method: "PUT", json: {} }));
      return { client: owner, path: `/api/v1/groups/${groupId}/members/${user.id}` };
    },
  },
  "POST /api/v1/policies/validate": {
    action: null,
    arrange: async () => ({
      client: owner,
      path: "/api/v1/policies/validate",
      body: { service: "ntscout", document: READ_DOCUMENT },
    }),
  },
  "POST /api/v1/organizations/:orgId/policies": {
    action: "iam.policy.created",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/organizations/${world.acme.id}/policies`,
      body: { service: "ntscout", name: unique("Policy"), document: READ_DOCUMENT },
    }),
  },
  "PATCH /api/v1/policies/:policyId": {
    action: "iam.policy.updated",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/policies/${await createPolicy()}`,
      body: { name: unique("Renamed") },
    }),
  },
  "POST /api/v1/policies/:policyId/versions": {
    action: "iam.policy.version_created",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/policies/${await createPolicy()}/versions`,
      body: { document: READ_DOCUMENT, expectedVersion: 1 },
    }),
  },
  "POST /api/v1/policies/:policyId/rollback": {
    action: "iam.policy.rolled_back",
    arrange: async () => {
      const policyId = await createPolicy();
      await expectOk(
        owner.post(`/api/v1/policies/${policyId}/versions`, { document: READ_DOCUMENT, expectedVersion: 1 })
      );
      return {
        client: owner,
        path: `/api/v1/policies/${policyId}/rollback`,
        body: { targetVersion: 1, expectedVersion: 2 },
      };
    },
  },
  "POST /api/v1/policies/:policyId/attachments": {
    action: "iam.policy.attached",
    arrange: async () => ({
      client: owner,
      path: `/api/v1/policies/${await createPolicy()}/attachments`,
      body: { principal: { type: "role", role: "member" } },
    }),
  },
  "DELETE /api/v1/attachments/:attachmentId": {
    action: "iam.policy.detached",
    arrange: async () => {
      const body = { principal: { type: "role", role: "member" } };
      const { id } = await expectOk(
        owner.post<{ id: string }>(`/api/v1/policies/${await createPolicy()}/attachments`, body)
      );
      return { client: owner, path: `/api/v1/attachments/${id}` };
    },
  },
  // L4
  "POST /api/v1/oauth/authorization-context": {
    action: null,
    arrange: async () => {
      const { client, oauthQuery } = await pendingAuthorization();
      return { client, path: "/api/v1/oauth/authorization-context", body: { oauthQuery } };
    },
  },
  "POST /api/v1/oauth/organization-selection": {
    action: "oauth.organization_selected",
    arrange: async () => {
      const { client, oauthQuery } = await pendingAuthorization();
      return {
        client,
        path: "/api/v1/oauth/organization-selection",
        body: { oauthQuery, organizationId: world.acme.id },
      };
    },
  },
  "POST /api/v1/oauth-clients": {
    action: "oauth.client.created",
    arrange: async () => ({
      client: admin,
      path: "/api/v1/oauth-clients",
      body: {
        clientId: unique("sec27"),
        type: "public",
        service: "ntscout",
        name: "SEC-27 client",
        redirectUris: ["https://rp.example.test/callback"],
        scopes: ["openid"],
      },
    }),
  },
  "PATCH /api/v1/oauth-clients/:clientId": {
    action: "oauth.client.updated",
    arrange: async () => ({
      client: admin,
      path: `/api/v1/oauth-clients/${await createOAuthClient()}`,
      body: { name: "Renamed" },
    }),
  },
  "POST /api/v1/oauth-clients/:clientId/secret/rotate": {
    action: "oauth.client.secret_rotated",
    arrange: async () => ({
      client: admin,
      path: `/api/v1/oauth-clients/${await createOAuthClient()}/secret/rotate`,
      body: {},
    }),
  },
  "DELETE /api/v1/me/oauth-consents/:consentId": {
    action: "oauth.consent.revoked",
    arrange: async () => {
      const client = await signIn(runtime, world.alice);
      await runAuthorization(client, world.alice, { select: world.acme.id });
      const page = await expectOk(
        client.get<{ items: { id: string; organization: { id: string } | null }[] }>("/api/v1/me/oauth-consents")
      );
      const consent = page.items.find(item => item.organization?.id === world.acme.id);
      if (!consent) throw new Error("no NTScout consent for Acme");
      return { client, path: `/api/v1/me/oauth-consents/${consent.id}` };
    },
  },
  "POST /api/v1/oauth/signing-keys/rotate": {
    action: "oauth.signing_key.rotated",
    arrange: async () => ({ client: admin, path: "/api/v1/oauth/signing-keys/rotate", body: { reason: "scheduled" } }),
  },
};

const routes = mutationRoutes(runtime.app);

beforeAll(async () => {
  world = await prepareOAuthWorld(runtime);
  admin = await elevatedAdmin(runtime, world.admin);
  const acmeOwner = await createUserWithPassword(runtime);
  await insertTestMembership(db, { organizationId: world.acme.id, userId: acmeOwner.id, role: "owner" });
  owner = await signIn(runtime, acmeOwner);
  plain = (await member()).client;
  for (const identifier of ["ntscout:report:read", "ntscout:report:*"]) {
    const kind = identifier.endsWith("*") ? "resource" : "action";
    await expectOk(admin.post("/api/v1/services/ntscout/catalog", { kind, identifier }));
  }
});

afterAll(async () => {
  await runtime.close();
});

function eventsOf(response: { headers: Headers }) {
  const requestId = response.headers.get("x-request-id");
  if (!requestId) throw new Error("response without x-request-id");
  return db.select().from(schema.auditEvents).where(eq(schema.auditEvents.requestId, requestId));
}

function send(client: TestHttpClient, route: Route, call: Call) {
  return client.request(call.path, { method: route.method, ...(call.body === undefined ? {} : { json: call.body }) });
}

describe("SEC-27 generated audit matrix", () => {
  test("SEC-27 every mutation route of the registry has a fixture, and every fixture a route", () => {
    expect(routes.length).toBeGreaterThan(30);
    expect(Object.keys(FIXTURES).toSorted()).toEqual(routes.map(route => `${route.method} ${route.path}`).toSorted());
  });

  for (const route of routes) {
    const key = `${route.method} ${route.path}`;
    const guarded = GUARDED_ACCESS.has(route.access);
    const expectation = route.audited ? "one success event" : "nothing (x-ntauth-audit: none)";
    test(`SEC-27 ${key} records ${expectation}${guarded ? ", a refusal one denied event" : ""}`, async () => {
      const fixture = FIXTURES[key];
      if (!fixture) throw new Error(`${key} needs a fixture`);
      expect(fixture.action === null, `${key}: fixture and x-ntauth-audit disagree`).toBe(!route.audited);
      const call = await fixture.arrange();

      if (guarded) {
        const refused = await send(plain, route, call);
        expect(refused.status, `${key} refused`).toBe(403);
        const denied = await eventsOf(refused);
        expect(denied.map(event => event.outcome)).toEqual(["denied"]);
      }

      const response = await send(call.client, route, call);
      expect(response.status, `${key}: ${response.text}`).toBeGreaterThanOrEqual(200);
      expect(response.status, `${key}: ${response.text}`).toBeLessThan(300);
      const events = await eventsOf(response);
      expect(events.map(event => `${event.action}:${event.outcome}`)).toEqual(
        fixture.action === null ? [] : [`${fixture.action}:success`]
      );
    });
  }
});
