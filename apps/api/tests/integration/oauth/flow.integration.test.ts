// P7 end to end on the real API (authorize, sign-in, organization, consent, code, token, refresh,
// userinfo, revocation, logout), with the decisions D9 and D10 and the server-side organization
// binding of SEC-22. Ported from old:apps/api/tests/integration/auth/oauth-provider.integration.test.ts.
// oxlint-disable eslint/no-await-in-loop -- protocol steps run one after another on purpose.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { DomainError, schema } from "@neotamia/ntauth-database";
import { NTSCOUT_AUDIENCE } from "@neotamia/permissions";
import { eq } from "drizzle-orm";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { TEST_ISSUER, TEST_ORIGIN } from "../../support/env";
import {
  POST_LOGOUT_URI,
  REDIRECT_URI,
  auditActions,
  authorizationUrl,
  backend,
  browser,
  capturedLogs,
  createOAuthRuntime,
  decodeJwt,
  elevatedAdmin,
  exchangeCode,
  formPost,
  nextLocation,
  prepareOAuthWorld,
  refresh,
  runAuthorization,
  setUserStatus,
  type OAuthFixture,
} from "./support";

let runtime: Runtime;
let fixture: OAuthFixture;

beforeAll(async () => {
  runtime = await createOAuthRuntime();
});
afterAll(async () => {
  await runtime.close();
});
beforeEach(async () => {
  fixture = await prepareOAuthWorld(runtime);
});

function verifier() {
  const binding = oauthBindingOf(runtime.auth);
  if (!binding) throw new Error("OAuth extension missing");
  return binding.runtime.verifier;
}

async function verifyCode(token: string): Promise<string> {
  try {
    await verifier().verify(token);
    return "ok";
  } catch (error) {
    if (error instanceof DomainError) return error.code;
    throw error;
  }
}

async function tokensFor(organizationId: string, scope?: string) {
  const client = browser(runtime);
  const flow = await runAuthorization(client, fixture.alice, { select: organizationId, ...(scope ? { scope } : {}) });
  const tokens = await exchangeCode(backend(runtime), flow);
  expect(tokens.status).toBe(200);
  return { client, flow, tokens: tokens.body };
}

describe("P7 authorization code + PKCE", () => {
  test("P7 full flow: sign-in, organization, consent, callback with state and iss, tokens with the exact claims", async () => {
    const client = browser(runtime);
    const flow = await runAuthorization(client, fixture.alice, { select: fixture.acme.id });
    expect(flow.pages).toEqual(["/sign-in", "/select-organization", "/consent"]);
    expect(`${flow.callback.origin}${flow.callback.pathname}`).toBe(REDIRECT_URI);
    expect(flow.callback.searchParams.get("state")).toBe(flow.prepared.state);
    expect(flow.callback.searchParams.get("iss")).toBe(TEST_ISSUER);

    const response = await exchangeCode(backend(runtime), flow);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toContain("no-store");
    const tokens = response.body;
    expect(tokens.refresh_token.startsWith("ntauth_refresh_")).toBe(true);
    expect(tokens.expires_in).toBe(900);

    const access = decodeJwt(tokens.access_token);
    expect(access.header).toMatchObject({ typ: "at+jwt", alg: "ES256" });
    expect(typeof access.header.kid).toBe("string");
    expect(Object.keys(access.payload).toSorted()).toEqual(
      [
        "aud",
        "azp",
        "client_id",
        "exp",
        "iat",
        "iss",
        "jti",
        "organization_id",
        "scope",
        "service",
        "sid",
        "sub",
      ].toSorted()
    );
    expect(access.payload).toMatchObject({
      iss: TEST_ISSUER,
      sub: fixture.alice.id,
      azp: "ntscout",
      client_id: "ntscout",
      organization_id: fixture.acme.id,
      service: "ntscout",
      aud: [NTSCOUT_AUDIENCE, `${TEST_ISSUER}/oauth2/userinfo`],
    });
    expect(Number(access.payload.exp) - Number(access.payload.iat)).toBe(900);
    expect(String(access.payload.jti).length).toBeGreaterThanOrEqual(16);

    const id = decodeJwt(tokens.id_token);
    expect(id.payload.nonce).toBe(flow.prepared.nonce);
    expect(id.payload.aud).toBe("ntscout");
    expect(await verifyCode(tokens.access_token)).toBe("ok");
  });

  test("P7 refresh rotates the token, keeps organization and session, and re-checks the grant", async () => {
    const { tokens } = await tokensFor(fixture.acme.id);
    const first = await refresh(backend(runtime), tokens.refresh_token);
    expect(first.status).toBe(200);
    expect(first.body.refresh_token).not.toBe(tokens.refresh_token);
    const claims = decodeJwt(first.body.access_token).payload;
    expect(claims.organization_id).toBe(fixture.acme.id);
    expect(claims.sid).toBe(decodeJwt(tokens.access_token).payload.sid);

    await fixture.world.revokeGrant(fixture.alice.id, fixture.acme.id);
    const denied = await refresh(backend(runtime), first.body.refresh_token);
    expect(denied.status).toBe(400);
    expect(denied.body.error).toBe("invalid_grant");
  });

  test("P7 refresh replay revokes the whole family and is audited", async () => {
    const { tokens } = await tokensFor(fixture.acme.id);
    const rotated = await refresh(backend(runtime), tokens.refresh_token);
    expect(rotated.status).toBe(200);
    const replay = await refresh(backend(runtime), tokens.refresh_token);
    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe("invalid_grant");
    const family = await refresh(backend(runtime), rotated.body.refresh_token);
    expect(family.body.error).toBe("invalid_grant");
    expect(await auditActions(runtime)).toContain("oauth.refresh.replay_detected");
  });

  test("D9 consent is asked once per user, client and organization", async () => {
    await tokensFor(fixture.acme.id);
    const client = browser(runtime);
    const again = await runAuthorization(client, fixture.alice, { select: fixture.acme.id });
    expect(again.pages).toEqual(["/sign-in", "/select-organization"]);
    const other = await runAuthorization(client, fixture.alice, { select: fixture.beta.id });
    expect(other.pages).toEqual(["/select-organization", "/consent"]);
  });

  test("D10 a single eligible organization is selected without the page", async () => {
    await fixture.world.revokeGrant(fixture.alice.id, fixture.beta.id);
    const flow = await runAuthorization(browser(runtime), fixture.alice);
    expect(flow.pages).toEqual(["/sign-in", "/consent"]);
    const tokens = await exchangeCode(backend(runtime), flow);
    expect(decodeJwt(tokens.body.access_token).payload.organization_id).toBe(fixture.acme.id);
  });

  test("P7 no eligible organization: empty list, then access_denied back to the client", async () => {
    await fixture.world.revokeGrant(fixture.alice.id, fixture.acme.id);
    await fixture.world.revokeGrant(fixture.alice.id, fixture.beta.id);
    const client = browser(runtime);
    const prepared = await authorizationUrl();
    const login = nextLocation(await client.get(prepared.url));
    const signedIn = await client.post("/api/auth/sign-in/email", {
      email: fixture.alice.email,
      password: fixture.alice.password,
      oauth_query: login.search.slice(1),
    });
    const page = nextLocation(signedIn);
    expect(page.pathname).toBe("/select-organization");
    const context = await client.post<{ organizations: unknown[]; client: { name: string } }>(
      "/api/v1/oauth/authorization-context",
      { oauthQuery: page.search.slice(1) }
    );
    expect(context.status).toBe(200);
    expect(context.body.organizations).toEqual([]);
    expect(context.body.client.name).toBe("NTScout");
    const back = await client.post("/api/auth/oauth2/consent", { accept: false, oauth_query: page.search.slice(1) });
    const target = nextLocation(back);
    expect(`${target.origin}${target.pathname}`).toBe(REDIRECT_URI);
    expect(target.searchParams.get("error")).toBe("access_denied");
    expect(target.searchParams.get("state")).toBe(prepared.state);
  });

  test("P7 authorization context lists eligible organizations, preselects a valid hint and shows the choice", async () => {
    const client = browser(runtime);
    const prepared = await authorizationUrl({ organizationId: fixture.beta.id });
    const login = nextLocation(await client.get(prepared.url));
    const page = nextLocation(
      await client.post("/api/auth/sign-in/email", {
        email: fixture.alice.email,
        password: fixture.alice.password,
        oauth_query: login.search.slice(1),
      })
    );
    const oauthQuery = page.search.slice(1);
    const context = await client.post<{
      organizations: { id: string; name: string; role: string }[];
      preselectedOrganizationId: string | null;
      selectedOrganization: unknown;
      scopes: { scope: string; description: string }[];
    }>("/api/v1/oauth/authorization-context", { oauthQuery });
    expect(context.body.organizations.map(entry => entry.name)).toEqual(["Acme", "Beta"]);
    expect(context.body.preselectedOrganizationId).toBe(fixture.beta.id);
    expect(context.body.selectedOrganization).toBeNull();
    expect(context.body.scopes.map(entry => entry.scope)).toContain("ntscout:access");
    const selected = await client.post<{ redirectTo: string }>("/api/v1/oauth/organization-selection", {
      oauthQuery,
      organizationId: fixture.beta.id,
    });
    const consent = new URL(selected.body.redirectTo, TEST_ORIGIN);
    expect(consent.pathname).toBe("/consent");
    const onConsent = await client.post<{ selectedOrganization: { id: string; name: string } }>(
      "/api/v1/oauth/authorization-context",
      { oauthQuery: consent.search.slice(1) }
    );
    expect(onConsent.body.selectedOrganization).toEqual({ id: fixture.beta.id, name: "Beta" });
  });

  test("SEC-22 a non-eligible organization is never proposed and is refused when forced", async () => {
    const client = browser(runtime);
    const prepared = await authorizationUrl({ organizationId: crypto.randomUUID() });
    const login = nextLocation(await client.get(prepared.url));
    const page = nextLocation(
      await client.post("/api/auth/sign-in/email", {
        email: fixture.alice.email,
        password: fixture.alice.password,
        oauth_query: login.search.slice(1),
      })
    );
    const oauthQuery = page.search.slice(1);
    const context = await client.post<{ preselectedOrganizationId: string | null }>(
      "/api/v1/oauth/authorization-context",
      { oauthQuery }
    );
    expect(context.body.preselectedOrganizationId).toBeNull();
    const outsider = await prepareOutsiderOrganization();
    const forced = await client.post("/api/v1/oauth/organization-selection", { oauthQuery, organizationId: outsider });
    expect(forced.status).toBe(400);
    expect(forced.problem?.code).toBe("ORGANIZATION_CONTEXT_INVALID");
    // Continuing without a stored context goes back to the selection page, never to a code.
    const resumed = await client.post("/api/auth/oauth2/continue", { postLogin: true, oauth_query: oauthQuery });
    expect(nextLocation(resumed).pathname).toBe("/select-organization");
  });

  test("SEC-22 the context of another session does not authorize this one", async () => {
    const first = browser(runtime);
    const prepared = await authorizationUrl();
    const login = nextLocation(await first.get(prepared.url));
    const page = nextLocation(
      await first.post("/api/auth/sign-in/email", {
        email: fixture.alice.email,
        password: fixture.alice.password,
        oauth_query: login.search.slice(1),
      })
    );
    const oauthQuery = page.search.slice(1);
    expect(
      (await first.post("/api/v1/oauth/organization-selection", { oauthQuery, organizationId: fixture.acme.id })).status
    ).toBe(200);
    const second = browser(runtime);
    await second.post("/api/auth/sign-in/email", { email: fixture.alice.email, password: fixture.alice.password });
    const resumed = await second.post("/api/auth/oauth2/continue", { postLogin: true, oauth_query: oauthQuery });
    expect(nextLocation(resumed).pathname).toBe("/select-organization");
  });

  test("SEC-22 membership suspended between consent and code exchange: invalid_grant", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    await fixture.world.suspendMembership(fixture.alice.id, fixture.acme.id);
    const tokens = await exchangeCode(backend(runtime), flow);
    expect(tokens.status).toBe(400);
    expect(tokens.body.error).toBe("invalid_grant");
  });

  test("SEC-24 refresh after user suspension or membership removal: invalid_grant", async () => {
    const suspended = await tokensFor(fixture.acme.id);
    await setUserStatus(runtime, fixture.alice.id, "suspended");
    expect((await refresh(backend(runtime), suspended.tokens.refresh_token)).body.error).toBe("invalid_grant");
    expect(await verifyCode(suspended.tokens.access_token)).toBe("INVALID_TOKEN");
    await setUserStatus(runtime, fixture.alice.id, "active");

    const removed = await tokensFor(fixture.beta.id);
    await fixture.world.suspendMembership(fixture.alice.id, fixture.beta.id);
    expect((await refresh(backend(runtime), removed.tokens.refresh_token)).body.error).toBe("invalid_grant");
  });

  test("P7 userinfo returns only the claims of the granted scopes", async () => {
    const full = await tokensFor(fixture.acme.id);
    const info = await backend(runtime).get<Record<string, unknown>>("/api/auth/oauth2/userinfo", {
      headers: { authorization: `Bearer ${full.tokens.access_token}` },
    });
    expect(info.status).toBe(200);
    expect(info.body).toMatchObject({
      sub: fixture.alice.id,
      name: "Alice Martin",
      email: fixture.alice.email,
      email_verified: true,
    });

    const minimal = await tokensFor(fixture.beta.id, "openid ntscout:access");
    const reduced = await backend(runtime).get<Record<string, unknown>>("/api/auth/oauth2/userinfo", {
      headers: { authorization: `Bearer ${minimal.tokens.access_token}` },
    });
    expect(reduced.status).toBe(200);
    expect(reduced.body.sub).toBe(fixture.alice.id);
    expect(reduced.body.email).toBeUndefined();
    expect(reduced.body.name).toBeUndefined();
  });

  test("P7 revocation of the access token (by jti) and of the refresh token", async () => {
    const { tokens } = await tokensFor(fixture.acme.id);
    const revoked = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token: tokens.access_token,
      token_type_hint: "access_token",
    });
    expect(revoked.status).toBe(200);
    expect(await verifyCode(tokens.access_token)).toBe("INVALID_TOKEN");
    const info = await backend(runtime).get("/api/auth/oauth2/userinfo", {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(info.status).toBe(401);
    const jti = String(decodeJwt(tokens.access_token).payload.jti);
    const [row] = await runtime.connection.db
      .select()
      .from(schema.oauthTokenRevocations)
      .where(eq(schema.oauthTokenRevocations.jti, jti));
    expect(row?.clientId).toBe("ntscout");

    const refreshRevoked = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token: tokens.refresh_token,
      token_type_hint: "refresh_token",
    });
    expect(refreshRevoked.status).toBe(200);
    expect((await refresh(backend(runtime), tokens.refresh_token)).body.error).toBe("invalid_grant");

    const unknown = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token: "ntauth_refresh_unknown",
    });
    expect(unknown.status).toBe(200);
  });

  test("P7 logout with a registered post_logout_redirect_uri ends the session; offline_access outlives it", async () => {
    const { client, tokens } = await tokensFor(fixture.acme.id);
    const params = new URLSearchParams({
      id_token_hint: tokens.id_token,
      post_logout_redirect_uri: POST_LOGOUT_URI,
      state: "bye",
    });
    const response = await client.get(`/api/auth/oauth2/end-session?${params}`);
    expect(response.status).toBe(302);
    const target = new URL(response.headers.get("location") ?? "");
    expect(`${target.origin}${target.pathname}`).toBe(POST_LOGOUT_URI);
    expect(target.searchParams.get("state")).toBe("bye");
    expect((await client.get<unknown>("/api/auth/get-session")).body).toBeNull();
    // Standard OIDC (docs/v2/l4-oauth.md): the RP-initiated logout ends the NTAuth session, not the
    // offline_access family; an RP that wants it gone revokes its refresh token (RFC 7009).
    expect(await verifyCode(tokens.access_token)).toBe("ok");
    const refreshed = await refresh(backend(runtime), tokens.refresh_token);
    expect(refreshed.status).toBe(200);
    expect(decodeJwt(refreshed.body.access_token).payload.sid).toBeUndefined();
    expect(await auditActions(runtime)).toContain("oauth.logout");
  });

  test("P7 logout without redirect, and with an unregistered URI (no redirection)", async () => {
    const first = await tokensFor(fixture.acme.id);
    const plain = await first.client.get(`/api/auth/oauth2/end-session?id_token_hint=${first.tokens.id_token}`);
    expect(plain.status).toBe(200);
    expect(plain.headers.get("location")).toBeNull();

    const second = await tokensFor(fixture.beta.id);
    const params = new URLSearchParams({
      id_token_hint: second.tokens.id_token,
      post_logout_redirect_uri: "https://evil.example.test/",
    });
    const response = await second.client.get(`/api/auth/oauth2/end-session?${params}`);
    expect(response.headers.get("location")).toBeNull();
  });

  test("SEC-06 the code exchange is audited with the server request ID, never the client one", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    const client = backend(runtime);
    const clientId = crypto.randomUUID();
    const response = await client.request("/api/auth/oauth2/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "x-request-id": clientId },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: flow.code,
        redirect_uri: REDIRECT_URI,
        client_id: "ntscout",
        code_verifier: flow.prepared.verifier,
        resource: NTSCOUT_AUDIENCE,
      }).toString(),
    });
    expect(response.status).toBe(200);
    const serverId = response.headers.get("x-request-id");
    expect(serverId).not.toBe(clientId);
    const [event] = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.token.issued"));
    expect(event?.requestId).toBe(serverId ?? "");
    expect(event?.organizationId).toBe(fixture.acme.id);
  });

  test("P7 audit trail carries the protocol events with server request IDs and no secret (SEC-27, SEC-31)", async () => {
    capturedLogs.length = 0;
    const { tokens, client } = await tokensFor(fixture.acme.id);
    await refresh(backend(runtime), tokens.refresh_token);
    await refresh(backend(runtime), tokens.refresh_token);
    await client.get(`/api/auth/oauth2/end-session?id_token_hint=${tokens.id_token}`);
    const actions = await auditActions(runtime);
    for (const action of [
      "oauth.authorize",
      "oauth.organization_selected",
      "oauth.consent.granted",
      "oauth.token.issued",
      "oauth.token.refreshed",
      "oauth.refresh.replay_detected",
      "oauth.logout",
    ]) {
      expect(actions).toContain(action);
    }
    const rows = await runtime.connection.db.select().from(schema.auditEvents);
    const dump = JSON.stringify(rows);
    for (const secret of [tokens.access_token, tokens.refresh_token, tokens.id_token, fixture.alice.password]) {
      expect(dump.includes(secret)).toBe(false);
    }
    const issued = rows.find(row => row.action === "oauth.token.issued");
    expect(issued).toMatchObject({
      organizationId: fixture.acme.id,
      service: "ntscout",
      actorUserId: fixture.alice.id,
    });
    const logs = capturedLogs.join("\n");
    for (const needle of ["code=", "ntauth_refresh_", "ntauth_client_", tokens.access_token, fixture.alice.password]) {
      expect(logs.includes(needle)).toBe(false);
    }
  });
});

describe("offline_access (standard OIDC refresh semantics)", () => {
  const ONLINE_SCOPES = "openid profile email ntscout:access";

  test("SEC-24 an offline_access family survives sign-out: rotation, no sid, verifier and userinfo accept it", async () => {
    const { client, tokens } = await tokensFor(fixture.acme.id);
    await client.post("/api/auth/sign-out", {});
    expect((await client.get<unknown>("/api/auth/get-session")).body).toBeNull();
    expect(await verifyCode(tokens.access_token)).toBe("ok");

    const first = await refresh(backend(runtime), tokens.refresh_token);
    expect(first.status).toBe(200);
    expect(first.body.refresh_token).not.toBe(tokens.refresh_token);
    const claims = decodeJwt(first.body.access_token).payload;
    expect(claims.sid).toBeUndefined();
    expect(claims).toMatchObject({ organization_id: fixture.acme.id, service: "ntscout", sub: fixture.alice.id });
    expect(String(claims.scope).split(" ")).toContain("offline_access");
    expect(decodeJwt(first.body.id_token).payload.sid).toBeUndefined();
    expect(await verifyCode(first.body.access_token)).toBe("ok");
    expect(await userinfoStatus(first.body.access_token)).toBe(200);

    // RFC 7009 still revokes that access token by jti, with no session to record.
    const revoked = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token: first.body.access_token,
      token_type_hint: "access_token",
    });
    expect(revoked.status).toBe(200);
    expect(await verifyCode(first.body.access_token)).toBe("INVALID_TOKEN");
    const [row] = await runtime.connection.db
      .select()
      .from(schema.oauthTokenRevocations)
      .where(eq(schema.oauthTokenRevocations.jti, String(claims.jti)));
    expect(row).toMatchObject({ clientId: "ntscout", userId: fixture.alice.id, sessionId: null });

    // Rotation and replay detection still hold without a session: the replay ends the family.
    const second = await refresh(backend(runtime), first.body.refresh_token);
    expect(second.status).toBe(200);
    const replay = await refresh(backend(runtime), first.body.refresh_token);
    expect(replay.body.error).toBe("invalid_grant");
    expect((await refresh(backend(runtime), second.body.refresh_token)).body.error).toBe("invalid_grant");
    expect(await verifyCode(second.body.access_token)).toBe("INVALID_TOKEN");
    expect(await userinfoStatus(second.body.access_token)).toBe(401);
    expect(await auditActions(runtime)).toContain("oauth.refresh.replay_detected");
  });

  test("SEC-24 an offline_access family survives session revocation and session expiry", async () => {
    const revoked = await tokensFor(fixture.acme.id);
    expect((await revoked.client.post("/api/auth/revoke-sessions", {})).status).toBe(200);
    expect((await revoked.client.get<unknown>("/api/auth/get-session")).body).toBeNull();
    expect((await refresh(backend(runtime), revoked.tokens.refresh_token)).status).toBe(200);

    const expired = await tokensFor(fixture.beta.id);
    const sid = String(decodeJwt(expired.tokens.access_token).payload.sid);
    await runtime.connection.db
      .update(schema.session)
      .set({ expiresAt: new Date(Date.now() - 1000) })
      .where(eq(schema.session.id, sid));
    const refreshed = await refresh(backend(runtime), expired.tokens.refresh_token);
    expect(refreshed.status).toBe(200);
    expect(decodeJwt(refreshed.body.access_token).payload).toMatchObject({ organization_id: fixture.beta.id });
    expect(decodeJwt(refreshed.body.access_token).payload.sid).toBeUndefined();
  });

  test("SEC-24 without offline_access: no refresh token, and the access token ends with the session", async () => {
    const { client, tokens } = await tokensFor(fixture.acme.id, ONLINE_SCOPES);
    expect(tokens.refresh_token).toBeUndefined();
    expect(tokens.scope.split(" ")).not.toContain("offline_access");
    expect(await verifyCode(tokens.access_token)).toBe("ok");
    await client.post("/api/auth/sign-out", {});
    expect(await verifyCode(tokens.access_token)).toBe("INVALID_TOKEN");
    expect(await userinfoStatus(tokens.access_token)).toBe(401);
  });

  test("SEC-24 a refresh narrowed below offline_access is bound to the session and ends at sign-out", async () => {
    // Better Auth issues a refresh token only while offline_access is in the family: the narrowed one
    // is the last of its family, and it lives only as long as the session.
    const { client, tokens } = await tokensFor(fixture.acme.id);
    const narrowed = await refresh(backend(runtime), tokens.refresh_token, { scope: ONLINE_SCOPES });
    expect(narrowed.status).toBe(200);
    expect(narrowed.body.scope.split(" ")).not.toContain("offline_access");
    expect(typeof narrowed.body.refresh_token).toBe("string");

    await client.post("/api/auth/sign-out", {});
    expect((await refresh(backend(runtime), narrowed.body.refresh_token)).body.error).toBe("invalid_grant");
    expect(await verifyCode(narrowed.body.access_token)).toBe("INVALID_TOKEN");
  });

  test("SEC-24 an offline_access family ends with suspension, admin revocation, password change and deletion", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const alice = fixture.alice.id;

    // Each family is first detached from its session, to show the session is not what ends it.
    async function detachedFamily(organizationId = fixture.acme.id) {
      const granted = await tokensFor(organizationId);
      await granted.client.post("/api/auth/sign-out", {});
      return granted.tokens;
    }
    async function expectEnded(tokens: { refresh_token: string; access_token: string }, event: string) {
      const refused = await refresh(backend(runtime), tokens.refresh_token);
      expect({ event, error: refused.body.error }).toEqual({ event, error: "invalid_grant" });
      expect({ event, access: await verifyCode(tokens.access_token) }).toEqual({ event, access: "INVALID_TOKEN" });
    }

    const suspended = await detachedFamily();
    expect((await admin.patch(`/api/v1/users/${alice}/status`, { status: "suspended" })).status).toBe(200);
    await expectEnded(suspended, "suspension");
    expect((await admin.patch(`/api/v1/users/${alice}/status`, { status: "active" })).status).toBe(200);

    const revokedByAdmin = await detachedFamily();
    expect((await admin.post(`/api/v1/users/${alice}/sessions/revoke`, {})).status).toBe(200);
    await expectEnded(revokedByAdmin, "admin revocation");

    // The password change keeps the current session, not an offline family issued in it.
    const sameSession = browser(runtime);
    const flow = await runAuthorization(sameSession, fixture.alice, { select: fixture.acme.id });
    const changedTokens = (await exchangeCode(backend(runtime), flow)).body;
    const newPassword = `${fixture.alice.password}-2`;
    const changed = await sameSession.post("/api/v1/password/change", {
      currentPassword: fixture.alice.password,
      newPassword,
    });
    expect(changed.status).toBe(204);
    expect((await refresh(backend(runtime), changedTokens.refresh_token)).body.error).toBe("invalid_grant");
    fixture.alice.password = newPassword;

    const removedFromBeta = await detachedFamily(fixture.beta.id);
    await fixture.world.suspendMembership(alice, fixture.beta.id);
    expect((await refresh(backend(runtime), removedFromBeta.refresh_token)).body.error).toBe("invalid_grant");

    const grantRevoked = await detachedFamily();
    await fixture.world.revokeGrant(alice, fixture.acme.id);
    expect((await refresh(backend(runtime), grantRevoked.refresh_token)).body.error).toBe("invalid_grant");
    await fixture.world.grant(alice, fixture.acme.id);

    const deleted = await detachedFamily();
    expect((await admin.delete(`/api/v1/users/${alice}`)).status).toBe(204);
    await expectEnded(deleted, "deletion");
  });
});

async function userinfoStatus(accessToken: string): Promise<number> {
  const info = await backend(runtime).get("/api/auth/oauth2/userinfo", {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  return info.status;
}

async function prepareOutsiderOrganization(): Promise<string> {
  const [row] = await runtime.connection.db
    .insert(schema.organizations)
    .values({ name: "Outsider", slug: `outsider-${crypto.randomUUID().slice(0, 8)}` })
    .returning({ id: schema.organizations.id });
  if (!row) throw new Error("Organization insert failed");
  return row.id;
}
