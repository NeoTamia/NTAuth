// oxlint-disable eslint/no-await-in-loop -- fixtures and protocol steps run one after another on purpose.
// Shared support of the OAuth integration tests (lot L4): a runtime with the OAuth extension bound,
// the L2/L3 lookups replaced by the socle's in-memory double (until those lots land), the seeded
// NTScout client, and a minimal relying party that walks the P7 browser flow through the real API.
import type { ActiveMembership, EligibleOrganization } from "@neotamia/ntauth-database/repositories/organizations";
import { seedNtscout } from "@neotamia/ntauth-database/repositories/oauth";
import {
  createMembershipDirectoryDouble,
  grantTestPlatformAdmin,
  insertTestMembership,
  insertTestOrganization,
  resetDatabase,
  setTestSessionElevation,
} from "@neotamia/ntauth-database/test-support";
import { schema } from "@neotamia/ntauth-database";
import { createLogger } from "@neotamia/ntauth-observability";
import { createPkcePair, createTestHttpClient, randomState, type TestHttpClient } from "@neotamia/ntauth-test-utils";
import { NTSCOUT_AUDIENCE } from "@neotamia/permissions";
import { eq } from "drizzle-orm";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../../support/env";
import { browser, createTestRuntime, createUserWithPassword, signIn } from "../../support/runtime";

export const REDIRECT_URI = "https://ntscout.example.test/auth/callback";
export const POST_LOGOUT_URI = "https://ntscout.example.test/";
export const NTSCOUT_SCOPES = "openid profile email offline_access ntscout:access";

type Role = "owner" | "admin" | "member";

/** Mutable world behind the L2/L3 double: memberships, eligibility and grants stay consistent. */
export class DirectoryWorld {
  readonly seed: {
    memberships: ActiveMembership[];
    eligible: Record<string, EligibleOrganization[]>;
    grants: { userId: string; organizationId: string; service: string }[];
  } = { memberships: [], eligible: {}, grants: [] };
  readonly double = createMembershipDirectoryDouble(this.seed);
  readonly #organizations = new Map<string, { name: string; slug: string }>();

  organization(id: string, name: string, slug: string): void {
    this.#organizations.set(id, { name, slug });
  }

  member(userId: string, organizationId: string, role: Role = "member"): void {
    const organization = this.#organizations.get(organizationId);
    if (!organization) throw new Error("Unknown test organization");
    this.seed.memberships.push({
      organizationId,
      organizationName: organization.name,
      organizationSlug: organization.slug,
      userId,
      role,
    });
    this.#refresh();
  }

  grant(userId: string, organizationId: string, service = "ntscout"): void {
    this.seed.grants.push({ userId, organizationId, service });
    this.#refresh();
  }

  revokeGrant(userId: string, organizationId: string): void {
    this.seed.grants = this.seed.grants.filter(g => !(g.userId === userId && g.organizationId === organizationId));
    this.#refresh();
  }

  suspendMembership(userId: string, organizationId: string): void {
    this.seed.memberships = this.seed.memberships.filter(
      m => !(m.userId === userId && m.organizationId === organizationId)
    );
    this.#refresh();
  }

  #refresh(): void {
    // The double reads these arrays by reference: rebuild them in place.
    const grants = [...this.seed.grants];
    const memberships = [...this.seed.memberships];
    this.seed.grants.splice(0, this.seed.grants.length, ...grants);
    this.seed.memberships.splice(0, this.seed.memberships.length, ...memberships);
    for (const key of Object.keys(this.seed.eligible)) delete this.seed.eligible[key];
    for (const membership of memberships) {
      for (const grant of grants) {
        if (grant.userId !== membership.userId || grant.organizationId !== membership.organizationId) continue;
        const key = `${grant.userId}:${grant.service}`;
        const organization = this.#organizations.get(membership.organizationId);
        if (!organization) continue;
        (this.seed.eligible[key] ??= []).push({
          id: membership.organizationId,
          name: organization.name,
          slug: organization.slug,
          role: membership.role,
        });
      }
    }
    for (const list of Object.values(this.seed.eligible)) list.sort((a, b) => a.name.localeCompare(b.name));
  }
}

export interface OAuthFixture {
  runtime: Runtime;
  world: DirectoryWorld;
  admin: Awaited<ReturnType<typeof createUserWithPassword>>;
  alice: Awaited<ReturnType<typeof createUserWithPassword>>;
  acme: { id: string; name: string };
  beta: { id: string; name: string };
}

/** Every log line of the OAuth runtimes, for the SEC-31 assertions; nothing is printed. */
export const capturedLogs: string[] = [];

export async function createOAuthRuntime(options: Parameters<typeof createTestRuntime>[0] = {}): Promise<Runtime> {
  return createTestRuntime({
    ...options,
    overrides: { logger: createLogger("api", { sink: line => capturedLogs.push(line) }), ...options.overrides },
  });
}

/**
 * Fresh database: a platform admin (owner of the NTScout service), the seeded NTScout client, Alice
 * member of Acme and Beta with an NTScout grant in both (two eligible organizations).
 */
export async function prepareOAuthWorld(runtime: Runtime): Promise<OAuthFixture> {
  const db = runtime.connection.db;
  // Signing keys survive the reset: Better Auth caches the JWKS in memory (5 min, 30 s between two
  // reloads on an unknown kid), so a new key per test would make its userinfo and logout checks flaky.
  const keys = await db.select().from(schema.jwks);
  await resetDatabase(db);
  if (keys.length > 0) await db.insert(schema.jwks).values(keys);
  await runtime.redis.send("FLUSHDB", []);
  const world = new DirectoryWorld();
  const binding = oauthBindingOf(runtime.auth);
  if (!binding) throw new Error("OAuth extension missing");
  binding.useDirectory(world.double);

  const admin = await createUserWithPassword(runtime, { name: "Admin" });
  await grantTestPlatformAdmin(db, admin.id);
  await seedNtscout(db, { redirectUris: [REDIRECT_URI], postLogoutRedirectUris: [POST_LOGOUT_URI] });

  const alice = await createUserWithPassword(runtime, {
    name: "Alice Martin",
    email: `alice-${crypto.randomUUID()}@acme.test`,
  });
  const acmeRow = await insertTestOrganization(db, { name: "Acme", slug: `acme-${crypto.randomUUID().slice(0, 8)}` });
  const betaRow = await insertTestOrganization(db, { name: "Beta", slug: `beta-${crypto.randomUUID().slice(0, 8)}` });
  for (const organization of [acmeRow, betaRow]) {
    world.organization(organization.id, organization.name, organization.slug);
    await insertTestMembership(db, { organizationId: organization.id, userId: alice.id });
    world.member(alice.id, organization.id);
    world.grant(alice.id, organization.id);
  }
  return { runtime, world, admin, alice, acme: acmeRow, beta: betaRow };
}

/** Signs a platform administrator in with a verified MFA enrollment and a live elevation. */
export async function elevatedAdmin(runtime: Runtime, admin: { id: string; email: string; password: string }) {
  const db = runtime.connection.db;
  await db
    .insert(schema.mfaEnrollments)
    .values({ userId: admin.id, encryptedSecret: "v1:test:test", verifiedAt: new Date() })
    .onConflictDoNothing();
  const client = await signIn(runtime, admin);
  const session = await client.get<{ session: { id: string } }>("/api/auth/get-session");
  await setTestSessionElevation(db, session.body.session.id, new Date(Date.now() + 10 * 60 * 1000));
  return client;
}

export interface AuthorizationRequestOptions {
  clientId?: string;
  redirectUri?: string;
  scope?: string;
  resource?: string | null;
  prompt?: string;
  organizationId?: string;
  extra?: Record<string, string>;
  pkce?: "S256" | "plain" | "none";
}

export interface PreparedAuthorization {
  url: string;
  state: string;
  nonce: string;
  verifier: string;
}

export async function authorizationUrl(options: AuthorizationRequestOptions = {}): Promise<PreparedAuthorization> {
  const pkce = await createPkcePair();
  const state = randomState();
  const nonce = randomState();
  const params = new URLSearchParams({
    response_type: "code",
    client_id: options.clientId ?? "ntscout",
    redirect_uri: options.redirectUri ?? REDIRECT_URI,
    scope: options.scope ?? NTSCOUT_SCOPES,
    state,
    nonce,
  });
  if (options.resource !== null) params.set("resource", options.resource ?? NTSCOUT_AUDIENCE);
  if (options.pkce !== "none") {
    params.set("code_challenge", options.pkce === "plain" ? pkce.verifier : pkce.challenge);
    params.set("code_challenge_method", options.pkce === "plain" ? "plain" : "S256");
  }
  if (options.prompt) params.set("prompt", options.prompt);
  if (options.organizationId) params.set("organization_id", options.organizationId);
  for (const [key, value] of Object.entries(options.extra ?? {})) params.set(key, value);
  return { url: `/api/auth/oauth2/authorize?${params}`, state, nonce, verifier: pkce.verifier };
}

/** Location of a redirect (302) or of a Better Auth JSON continuation (`{ redirect, url }`). */
export function nextLocation(response: { status: number; headers: Headers; body: unknown }): URL {
  const location = response.headers.get("location") ?? (response.body as { url?: string } | undefined)?.url;
  if (!location) throw new Error(`No redirect (status ${response.status}): ${JSON.stringify(response.body)}`);
  return new URL(location, TEST_ORIGIN);
}

export interface FlowResult {
  callback: URL;
  code: string;
  prepared: PreparedAuthorization;
  /** Pages the browser went through, in order. */
  pages: string[];
}

/**
 * Walks authorize, sign-in (unless the client already holds a session), organization selection and
 * consent like the web pages do, and stops at the client callback.
 */
export async function runAuthorization(
  client: TestHttpClient,
  user: { email: string; password: string },
  options: AuthorizationRequestOptions & { organizationId?: string; select?: string; consent?: boolean } = {}
): Promise<FlowResult> {
  const prepared = await authorizationUrl(options);
  const pages: string[] = [];
  let response = await client.get(prepared.url);
  let next = nextLocation(response);
  for (let step = 0; step < 6 && next.origin === TEST_ORIGIN; step += 1) {
    pages.push(next.pathname);
    const oauthQuery = next.search.slice(1);
    if (next.pathname === "/sign-in") {
      response = await client.post("/api/auth/sign-in/email", { ...user, oauth_query: oauthQuery });
      next = nextLocation(response);
    } else if (next.pathname === "/select-organization") {
      const organizationId = options.select ?? options.organizationId;
      if (!organizationId) throw new Error("Organization selection required");
      response = await client.post("/api/v1/oauth/organization-selection", { oauthQuery, organizationId });
      if (response.status !== 200) throw new Error(`Selection failed: ${response.status} ${response.text}`);
      next = new URL((response.body as { redirectTo: string }).redirectTo, TEST_ORIGIN);
    } else if (next.pathname === "/consent") {
      response = await client.post("/api/auth/oauth2/consent", {
        accept: options.consent ?? true,
        oauth_query: oauthQuery,
      });
      next = nextLocation(response);
    } else {
      break;
    }
  }
  const code = next.searchParams.get("code");
  if (!code) throw new Error(`No code at ${next.toString()}`);
  return { callback: next, code, prepared, pages };
}

export interface TokenResponse {
  access_token: string;
  id_token: string;
  refresh_token: string;
  expires_in: number;
  scope: string;
  token_type: string;
}

/** `application/x-www-form-urlencoded` POST to a protocol endpoint, as a relying party backend. */
export function formPost<T = unknown>(client: TestHttpClient, path: string, fields: Record<string, string>) {
  return client.request<T>(path, {
    method: "POST",
    body: new URLSearchParams(fields).toString(),
    headers: { "content-type": "application/x-www-form-urlencoded" },
  });
}

export function exchangeCode(client: TestHttpClient, flow: FlowResult, overrides: Record<string, string> = {}) {
  return formPost<TokenResponse & { error?: string }>(client, "/api/auth/oauth2/token", {
    grant_type: "authorization_code",
    code: flow.code,
    redirect_uri: REDIRECT_URI,
    client_id: "ntscout",
    code_verifier: flow.prepared.verifier,
    resource: NTSCOUT_AUDIENCE,
    ...overrides,
  });
}

export function refresh(client: TestHttpClient, refreshToken: string, overrides: Record<string, string> = {}) {
  return formPost<TokenResponse & { error?: string }>(client, "/api/auth/oauth2/token", {
    grant_type: "refresh_token",
    refresh_token: refreshToken,
    client_id: "ntscout",
    resource: NTSCOUT_AUDIENCE,
    ...overrides,
  });
}

/** A relying-party backend: no cookies, its own origin. */
export function backend(runtime: Runtime) {
  return createTestHttpClient(runtime.app, { baseUrl: TEST_ORIGIN, origin: "https://ntscout.example.test" });
}

export function decodeJwt(token: string): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const [header, payload] = token.split(".");
  return {
    header: JSON.parse(Buffer.from(header ?? "", "base64url").toString("utf8")) as Record<string, unknown>,
    payload: JSON.parse(Buffer.from(payload ?? "", "base64url").toString("utf8")) as Record<string, unknown>,
  };
}

export async function auditActions(runtime: Runtime): Promise<string[]> {
  const rows = await runtime.connection.db
    .select({ action: schema.auditEvents.action })
    .from(schema.auditEvents)
    .orderBy(schema.auditEvents.createdAt);
  return rows.map(row => row.action);
}

export async function sessionIdOf(client: TestHttpClient): Promise<string> {
  const session = await client.get<{ session: { id: string } }>("/api/auth/get-session");
  return session.body.session.id;
}

export async function setUserStatus(runtime: Runtime, userId: string, status: "active" | "suspended") {
  await runtime.connection.db.update(schema.user).set({ status }).where(eq(schema.user.id, userId));
}

export { browser, signIn };

/** A second public client, written like the seed (same service), optionally without resource link. */
export async function insertPublicClient(
  runtime: Runtime,
  input: { clientId: string; scopes?: string[]; linkResource?: boolean; disabled?: boolean }
): Promise<void> {
  const db = runtime.connection.db;
  const now = new Date();
  await db.insert(schema.oauthClient).values({
    id: crypto.randomUUID(),
    clientId: input.clientId,
    disabled: input.disabled ?? false,
    skipConsent: false,
    enableEndSession: true,
    scopes: input.scopes ?? NTSCOUT_SCOPES.split(" "),
    clientCredentialsScopes: [],
    name: input.clientId,
    redirectUris: [REDIRECT_URI],
    postLogoutRedirectUris: [POST_LOGOUT_URI],
    tokenEndpointAuthMethod: "none",
    applicationType: "web",
    grantTypes: ["authorization_code", "refresh_token"],
    responseTypes: ["code"],
    requirePKCE: true,
    dpopBoundAccessTokens: false,
    referenceId: "ntscout",
    createdAt: now,
    updatedAt: now,
  });
  if (input.linkResource !== false) {
    await db
      .insert(schema.oauthClientResource)
      .values({ id: crypto.randomUUID(), clientId: input.clientId, resourceId: NTSCOUT_AUDIENCE });
  }
}

/** Browser at the sign-in page of a fresh authorization: returns the signed query it received. */
export async function signInPage(client: TestHttpClient, options: AuthorizationRequestOptions = {}) {
  const prepared = await authorizationUrl(options);
  const response = await client.get(prepared.url);
  return { prepared, response, location: nextLocation(response) };
}
