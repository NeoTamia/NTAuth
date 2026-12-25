// oxlint-disable eslint/no-await-in-loop -- token checks run one after another: each asserts the state the previous left.
// NTAUTH-138: a user lists the applications they authorized and revokes a consent. Revoking ends
// every token of the (user, client, organization) at once, `offline_access` families included:
// refresh, userinfo and effective-policies refuse them; the other organization keeps its grant.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import type { TestHttpClient } from "@neotamia/ntauth-test-utils";
import { and, eq, isNull } from "drizzle-orm";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { createUserWithPassword } from "../../support/runtime";
import {
  backend,
  browser,
  createOAuthRuntime,
  decodeJwt,
  exchangeCode,
  prepareOAuthWorld,
  refresh,
  runAuthorization,
  signIn,
  type OAuthFixture,
} from "./support";

interface ConsentEntry {
  id: string;
  client: { clientId: string; name: string; uri: string | null; icon: string | null };
  organization: { id: string; name: string } | null;
  scopes: string[];
  createdAt: string;
  lastUsedAt: string | null;
}

const ONLINE_SCOPES = "openid profile email ntscout:access";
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

async function tokensFor(organizationId: string, options: { client?: TestHttpClient; scope?: string } = {}) {
  const client = options.client ?? browser(runtime);
  const flow = await runAuthorization(client, fixture.alice, {
    select: organizationId,
    ...(options.scope ? { scope: options.scope } : {}),
  });
  const response = await exchangeCode(backend(runtime), flow);
  expect(response.status).toBe(200);
  return { client, flow, tokens: response.body };
}

async function consents(client: TestHttpClient) {
  const response = await client.get<{ items: ConsentEntry[]; nextCursor: null }>("/api/v1/me/oauth-consents");
  expect(response.status).toBe(200);
  return response.body.items;
}

async function consentOf(client: TestHttpClient, organizationId: string): Promise<ConsentEntry> {
  const entry = (await consents(client)).find(item => item.organization?.id === organizationId);
  if (!entry) throw new Error(`no consent for ${organizationId}`);
  return entry;
}

const revoke = (client: TestHttpClient, consentId: string) => client.delete(`/api/v1/me/oauth-consents/${consentId}`);

const userinfo = async (token: string) =>
  (await backend(runtime).get("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${token}` } })).status;

const policies = async (token: string, organizationId: string) =>
  (
    await backend(runtime).get(`/api/v1/iam/effective-policies?organization_id=${organizationId}&service=ntscout`, {
      headers: { authorization: `Bearer ${token}` },
    })
  ).status;

async function verifies(token: string): Promise<boolean> {
  const verifier = oauthBindingOf(runtime.auth)?.runtime.verifier;
  if (!verifier) throw new Error("OAuth extension not bound");
  return verifier.verify(token).then(
    () => true,
    () => false
  );
}

const liveFamilies = async (organizationId: string) =>
  (
    await runtime.connection.db
      .select({ id: schema.oauthRefreshToken.id })
      .from(schema.oauthRefreshToken)
      .where(
        and(
          eq(schema.oauthRefreshToken.userId, fixture.alice.id),
          eq(schema.oauthRefreshToken.referenceId, organizationId),
          isNull(schema.oauthRefreshToken.revoked)
        )
      )
  ).length;

describe("NTAUTH-138 listing the authorized applications", () => {
  test("SEC-29 one entry per client and organization: client card, organization, scopes, dates", async () => {
    const { client } = await tokensFor(fixture.acme.id);
    const acme = await consentOf(client, fixture.acme.id);
    expect(acme.client).toEqual({ clientId: "ntscout", name: "NTScout", uri: null, icon: null });
    expect(acme.organization).toEqual({ id: fixture.acme.id, name: "Acme" });
    expect(acme.scopes.toSorted()).toEqual(["email", "ntscout:access", "offline_access", "openid", "profile"]);
    expect(Date.parse(acme.createdAt)).toBeGreaterThan(0);
    // The code exchange is the last use.
    expect(acme.lastUsedAt).not.toBeNull();

    // A consent not used yet: no last use.
    await runAuthorization(client, fixture.alice, { select: fixture.beta.id });
    const beta = await consentOf(client, fixture.beta.id);
    expect(beta.lastUsedAt).toBeNull();
    expect(await consents(client)).toHaveLength(2);
  });

  test("SEC-29 a user sees only their own consents; without a session the routes answer 401", async () => {
    await tokensFor(fixture.acme.id);
    const bob = await createUserWithPassword(runtime, { name: "Bob" });
    expect(await consents(await signIn(runtime, bob))).toEqual([]);
    const anonymous = browser(runtime);
    expect((await anonymous.get("/api/v1/me/oauth-consents")).status).toBe(401);
    expect((await revoke(anonymous, "anything")).status).toBe(401);
  });
});

describe("NTAUTH-138 revoking a consent", () => {
  test("SEC-24 the triplet loses every token at once; the other organization keeps its own", async () => {
    const acme = await tokensFor(fixture.acme.id);
    const beta = await tokensFor(fixture.beta.id, { client: acme.client });
    // A rotated family: the access token of the refresh is revoked too.
    const rotated = await refresh(backend(runtime), acme.tokens.refresh_token);
    expect(rotated.status).toBe(200);
    expect(await policies(rotated.body.access_token, fixture.acme.id)).toBe(200);

    const consent = await consentOf(acme.client, fixture.acme.id);
    const response = await revoke(acme.client, consent.id);
    expect(response.status).toBe(204);

    expect((await consents(acme.client)).map(item => item.organization?.id)).toEqual([fixture.beta.id]);
    expect(await liveFamilies(fixture.acme.id)).toBe(0);
    // The NTAuth session is still alive: the session-bound path no longer saves these tokens.
    for (const token of [acme.tokens.access_token, rotated.body.access_token]) {
      expect(await userinfo(token)).toBe(401);
      expect(await policies(token, fixture.acme.id)).toBe(401);
      expect(await verifies(token)).toBe(false);
    }
    // The RP's next refresh is a plain refusal, not a replay: a replay would end every family of
    // the (client, user) pair, Beta's included.
    for (const presented of [rotated.body.refresh_token, acme.tokens.refresh_token]) {
      const again = await refresh(backend(runtime), presented);
      expect(again.status).toBe(400);
      expect(again.body.error).toBe("invalid_grant");
    }
    const replays = await runtime.connection.db
      .select({ id: schema.auditEvents.id })
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.refresh.replay_detected"));
    expect(replays).toEqual([]);

    // Beta is another consent: untouched.
    expect(await liveFamilies(fixture.beta.id)).toBe(1);
    expect(await userinfo(beta.tokens.access_token)).toBe(200);
    expect((await refresh(backend(runtime), beta.tokens.refresh_token)).status).toBe(200);

    const [event] = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.consent.revoked"));
    expect(event).toMatchObject({
      actorType: "user",
      actorUserId: fixture.alice.id,
      outcome: "success",
      resourceType: "oauth_consent",
      resourceId: "ntscout",
      organizationId: fixture.acme.id,
      service: "ntscout",
      requestId: response.headers.get("x-request-id") ?? "",
    });
    expect(event?.metadata).toEqual({ revokedRefreshFamilies: 1, revokedAccessTokens: 2 });
  });

  test("SEC-24 offline_access: a family refreshed after sign-out dies with the consent", async () => {
    const { client, tokens } = await tokensFor(fixture.acme.id);
    await client.post("/api/auth/sign-out", {});
    const offline = await refresh(backend(runtime), tokens.refresh_token);
    expect(offline.status).toBe(200);
    expect(decodeJwt(offline.body.access_token).payload.sid).toBeUndefined();
    expect(await userinfo(offline.body.access_token)).toBe(200);

    const signedIn = await signIn(runtime, fixture.alice);
    expect((await revoke(signedIn, (await consentOf(signedIn, fixture.acme.id)).id)).status).toBe(204);
    expect(await userinfo(offline.body.access_token)).toBe(401);
    expect(await policies(offline.body.access_token, fixture.acme.id)).toBe(401);
    const refused = await refresh(backend(runtime), offline.body.refresh_token);
    expect(refused.status).toBe(400);
    expect(refused.body.error).toBe("invalid_grant");
  });

  test("SEC-24 without offline_access, the session-bound access token is revoked by jti", async () => {
    const { client, tokens } = await tokensFor(fixture.acme.id, { scope: ONLINE_SCOPES });
    expect(tokens.refresh_token).toBeUndefined();
    expect(await userinfo(tokens.access_token)).toBe(200);
    expect((await revoke(client, (await consentOf(client, fixture.acme.id)).id)).status).toBe(204);
    expect(await userinfo(tokens.access_token)).toBe(401);
    const { jti } = decodeJwt(tokens.access_token).payload;
    const [row] = await runtime.connection.db
      .select()
      .from(schema.oauthTokenRevocations)
      .where(eq(schema.oauthTokenRevocations.jti, String(jti)));
    expect(row).toMatchObject({ clientId: "ntscout", userId: fixture.alice.id });
  });

  test("SEC-24 a code issued before the revocation is not exchanged after it; a new authorization asks again", async () => {
    const client = browser(runtime);
    const flow = await runAuthorization(client, fixture.alice, { select: fixture.acme.id });
    expect((await revoke(client, (await consentOf(client, fixture.acme.id)).id)).status).toBe(204);
    const exchanged = await exchangeCode(backend(runtime), flow);
    expect(exchanged.status).toBe(400);
    expect(exchanged.body.error).toBe("invalid_grant");
    expect(await liveFamilies(fixture.acme.id)).toBe(0);

    const next = await runAuthorization(client, fixture.alice, { select: fixture.acme.id });
    expect(next.pages).toContain("/consent");
    expect((await exchangeCode(backend(runtime), next)).status).toBe(200);
  });

  test("SEC-29 another user's consent, an unknown or an already revoked one: 404, nothing changes", async () => {
    const { client, tokens } = await tokensFor(fixture.acme.id);
    const consent = await consentOf(client, fixture.acme.id);
    const bob = await createUserWithPassword(runtime, { name: "Bob" });
    const intruder = await signIn(runtime, bob);
    const foreign = await revoke(intruder, consent.id);
    expect(foreign.status).toBe(404);
    const unknown = await revoke(intruder, "unknown-consent-id");
    expect(unknown.status).toBe(404);
    // Same answer as an unknown ID: nothing tells that the consent exists.
    expect(foreign.body).toMatchObject({ code: "NOT_FOUND" });
    expect(unknown.body).toMatchObject({ code: "NOT_FOUND" });
    expect((await consents(client)).map(item => item.id)).toEqual([consent.id]);
    expect(await userinfo(tokens.access_token)).toBe(200);
    expect((await refresh(backend(runtime), tokens.refresh_token)).status).toBe(200);
    const events = await runtime.connection.db
      .select({ id: schema.auditEvents.id })
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.consent.revoked"));
    expect(events).toEqual([]);

    expect((await revoke(client, consent.id)).status).toBe(204);
    expect((await revoke(client, consent.id)).status).toBe(404);
  });

  test("SEC-07 the revocation is a cookie-authenticated mutation: another origin is refused", async () => {
    const { client } = await tokensFor(fixture.acme.id);
    const consent = await consentOf(client, fixture.acme.id);
    const forged = await client.request(`/api/v1/me/oauth-consents/${consent.id}`, {
      method: "DELETE",
      headers: { origin: "https://evil.example.test" },
    });
    expect(forged.status).toBe(403);
    expect(await consents(client)).toHaveLength(1);
  });
});

describe("NTAUTH-138 rate limit of the consent routes", () => {
  test("SEC-09 the list and the revocation share a per-IP budget (oauth_consents_ip)", async () => {
    const limited = await createOAuthRuntime({
      env: { RATE_LIMIT_ENABLED: "true", RATE_LIMIT_OAUTH_CONSENTS_IP: "2/60" },
      reset: false,
    });
    try {
      const client = await signIn(limited, fixture.alice);
      expect((await client.get("/api/v1/me/oauth-consents")).status).toBe(200);
      expect((await client.delete("/api/v1/me/oauth-consents/unknown-consent-id")).status).toBe(404);
      const refused = await client.get("/api/v1/me/oauth-consents");
      expect(refused.status).toBe(429);
      expect(Number(refused.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    } finally {
      await limited.close();
    }
  });
});
