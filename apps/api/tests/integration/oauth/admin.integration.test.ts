// OAuth client and signing key administration (spec 1.5, P1, P9, SEC-06, SEC-26, SEC-34, SEC-35).
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { DomainError, schema } from "@neotamia/ntauth-database";
import { NTSCOUT_CLIENT_ID } from "@neotamia/ntauth-database/repositories/oauth";
import { DAY, HOUR } from "@neotamia/ntauth-test-utils";
import { symmetricDecrypt } from "better-auth/crypto";
import { eq } from "drizzle-orm";
import { importJWK, SignJWT } from "jose";
import { oauthBindingOf } from "@/auth/oauth";
import { ensureSigningKey } from "@/auth/oauth/signing-keys";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../../support/env";
import {
  REDIRECT_URI,
  backend,
  browser,
  createOAuthRuntime,
  decodeJwt,
  elevatedAdmin,
  exchangeCode,
  formPost,
  prepareOAuthWorld,
  runAuthorization,
  signIn,
  signInPage,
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
  setSystemTime();
  fixture = await prepareOAuthWorld(runtime);
});
afterEach(() => {
  setSystemTime();
});

const NEW_CLIENT = {
  clientId: "ntscout-preview",
  name: "NTScout preview",
  type: "public",
  service: "ntscout",
  redirectUris: [REDIRECT_URI],
  postLogoutRedirectUris: ["https://ntscout.example.test/"],
  scopes: ["openid", "profile", "email", "offline_access", "ntscout:access"],
} as const;

function oauth() {
  const binding = oauthBindingOf(runtime.auth);
  if (!binding) throw new Error("OAuth extension missing");
  return binding.runtime;
}

describe("OAuth client administration", () => {
  test("SEC-26 the administration routes need an elevated platform administrator", async () => {
    const member = await signIn(runtime, fixture.alice);
    expect((await member.get("/api/v1/oauth-clients")).problem?.code).toBe("FORBIDDEN");
    const admin = await signIn(runtime, fixture.admin);
    expect((await admin.get("/api/v1/oauth-clients")).status).toBe(428);
    const elevated = await elevatedAdmin(runtime, fixture.admin);
    for (const path of [
      "/api/v1/oauth-clients",
      `/api/v1/oauth-clients/${NTSCOUT_CLIENT_ID}`,
      "/api/v1/oauth/signing-keys",
    ]) {
      expect((await elevated.get(path)).status).toBe(200);
    }
    expect((await browser(runtime).get("/api/v1/oauth-clients")).status).toBe(401);
  });

  test("SEC-34 a public client created by an administrator works end to end; SEC-06 audit carries the server request ID", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const created = await admin.post<{ client: Record<string, unknown>; clientSecret: string | null }>(
      "/api/v1/oauth-clients",
      NEW_CLIENT,
      { headers: { "x-request-id": "x".repeat(129) } }
    );
    expect(created.status).toBe(201);
    expect(created.body.clientSecret).toBeNull();
    expect(created.body.client).toMatchObject({
      clientId: NEW_CLIENT.clientId,
      type: "public",
      service: "ntscout",
      audience: "urn:neotamia:service:ntscout",
      disabled: false,
    });
    const requestId = created.headers.get("x-request-id");
    const [event] = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.client.created"));
    expect(event?.requestId).toBe(requestId ?? "");
    expect(event?.resourceId).toBe(NEW_CLIENT.clientId);

    const flow = await runAuthorization(browser(runtime), fixture.alice, {
      clientId: NEW_CLIENT.clientId,
      select: fixture.acme.id,
    });
    const tokens = await exchangeCode(backend(runtime), flow, { client_id: NEW_CLIENT.clientId });
    expect(tokens.status).toBe(200);
    expect(decodeJwt(tokens.body.access_token).payload.azp).toBe(NEW_CLIENT.clientId);
    const exchange = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.token.issued"));
    expect(exchange[0]?.requestId).toMatch(/^[0-9a-f-]{36}$/);
  });

  test("P1 the seeded NTScout client has the same shape as an administrator-created public client", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    await admin.post("/api/v1/oauth-clients", NEW_CLIENT);
    const rows = await runtime.connection.db.select().from(schema.oauthClient);
    const shape = (clientId: string) => {
      const row = rows.find(entry => entry.clientId === clientId);
      if (!row) throw new Error(`missing ${clientId}`);
      return {
        clientSecret: row.clientSecret,
        disabled: row.disabled,
        skipConsent: row.skipConsent,
        enableEndSession: row.enableEndSession,
        scopes: row.scopes,
        clientCredentialsScopes: row.clientCredentialsScopes,
        tokenEndpointAuthMethod: row.tokenEndpointAuthMethod,
        applicationType: row.applicationType,
        grantTypes: row.grantTypes,
        responseTypes: row.responseTypes,
        requirePKCE: row.requirePKCE,
        dpopBoundAccessTokens: row.dpopBoundAccessTokens,
        subjectType: row.subjectType,
        referenceId: row.referenceId,
      };
    };
    expect(shape(NTSCOUT_CLIENT_ID)).toEqual(shape(NEW_CLIENT.clientId));
    const links = await runtime.connection.db.select().from(schema.oauthClientResource);
    expect(links.map(link => link.clientId).toSorted()).toEqual([NTSCOUT_CLIENT_ID, NEW_CLIENT.clientId].toSorted());
  });

  test("SEC-34 invalid redirect URIs are refused with 422, a duplicate client with 409", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    for (const uri of [
      "http://ntscout.example.test/cb",
      "https://ntscout.example.test/cb#x",
      "https://*.example.test/cb",
      "https://NTScout.example.test/cb",
      "/relative",
    ]) {
      const response = await admin.post("/api/v1/oauth-clients", { ...NEW_CLIENT, redirectUris: [uri] });
      expect({ uri, status: response.status }).toEqual({ uri, status: 422 });
    }
    expect(
      (await admin.post("/api/v1/oauth-clients", { ...NEW_CLIENT, clientId: NTSCOUT_CLIENT_ID })).problem?.code
    ).toBe("OAUTH_CLIENT_EXISTS");
    expect(
      (await admin.patch(`/api/v1/oauth-clients/${NTSCOUT_CLIENT_ID}`, { redirectUris: ["https://x.test/a#b"] })).status
    ).toBe(422);
  });

  test("SEC-34 a client with an http loopback redirect URI (RFC 8252) completes the flow, matched exactly", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const loopback = "http://127.0.0.1:53682/callback";
    const created = await admin.post("/api/v1/oauth-clients", {
      ...NEW_CLIENT,
      clientId: "ntscout-cli",
      redirectUris: [loopback, "http://[::1]:53682/callback", "http://localhost:53682/callback"],
      postLogoutRedirectUris: ["http://127.0.0.1:53682/"],
    });
    expect(created.status).toBe(201);
    for (const uri of ["http://localhost.evil.com/callback", "http://127.0.0.1.nip.io/callback"]) {
      const refused = await admin.post("/api/v1/oauth-clients", { ...NEW_CLIENT, redirectUris: [uri] });
      expect({ uri, status: refused.status }).toEqual({ uri, status: 422 });
    }

    const flow = await runAuthorization(browser(runtime), fixture.alice, {
      clientId: "ntscout-cli",
      redirectUri: loopback,
      select: fixture.acme.id,
    });
    expect(`${flow.callback.origin}${flow.callback.pathname}`).toBe(loopback);
    const tokens = await exchangeCode(backend(runtime), flow, { client_id: "ntscout-cli", redirect_uri: loopback });
    expect(tokens.status).toBe(200);

    // The loopback exception does not relax the comparison: another port or host is not registered.
    const client = await signIn(runtime, fixture.alice);
    for (const redirectUri of [
      "http://127.0.0.1:53683/callback",
      "http://127.0.0.1:53682/callback/",
      "http://localhost:53683/callback",
    ]) {
      const { location } = await signInPage(client, { clientId: "ntscout-cli", redirectUri });
      expect({ redirectUri, origin: location.origin }).toEqual({ redirectUri, origin: TEST_ORIGIN });
      expect(location.searchParams.get("error")).toBeTruthy();
    }
  });

  test("SEC-34 a confidential client secret is shown once, stored hashed, rotates, and authenticates", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const created = await admin.post<{ clientSecret: string }>("/api/v1/oauth-clients", {
      ...NEW_CLIENT,
      clientId: "ntscout-backend",
      type: "confidential",
    });
    expect(created.status).toBe(201);
    const secret = created.body.clientSecret;
    expect(secret.startsWith("ntauth_client_")).toBe(true);
    for (const path of ["/api/v1/oauth-clients", "/api/v1/oauth-clients/ntscout-backend"]) {
      expect((await admin.get(path)).text.includes(secret)).toBe(false);
    }
    const [row] = await runtime.connection.db
      .select()
      .from(schema.oauthClient)
      .where(eq(schema.oauthClient.clientId, "ntscout-backend"));
    expect(row?.clientSecret).toBeTruthy();
    expect(JSON.stringify(row).includes(secret.slice("ntauth_client_".length))).toBe(false);

    // Registered for client_secret_basic: the secret goes in the Authorization header.
    const authenticate = async (clientSecret: string) => {
      const credentials = Buffer.from(`ntscout-backend:${clientSecret}`).toString("base64");
      const response = await backend(runtime).request<{ error?: string }>("/api/auth/oauth2/revoke", {
        method: "POST",
        body: new URLSearchParams({ token: "ntauth_refresh_unknown" }).toString(),
        headers: { "content-type": "application/x-www-form-urlencoded", authorization: `Basic ${credentials}` },
      });
      return response.status === 200 ? "accepted" : (response.body.error ?? String(response.status));
    };
    expect(await authenticate(secret)).toBe("accepted");
    expect(await authenticate(`${secret}x`)).toBe("invalid_client");

    const rotated = await admin.post<{ clientSecret: string }>(
      "/api/v1/oauth-clients/ntscout-backend/secret/rotate",
      {}
    );
    expect(rotated.status).toBe(200);
    expect(rotated.body.clientSecret).not.toBe(secret);
    expect(await authenticate(rotated.body.clientSecret)).toBe("accepted");
    expect(await authenticate(secret)).toBe("invalid_client");
    const publicRotation = await admin.post(`/api/v1/oauth-clients/${NTSCOUT_CLIENT_ID}/secret/rotate`, {});
    expect(publicRotation.status).toBe(422);
  });

  test("SEC-34 disabling a client is immediate for authorize, token and refresh, and audited", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    const pending = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const updated = await admin.patch<{ disabled: boolean }>(`/api/v1/oauth-clients/${NTSCOUT_CLIENT_ID}`, {
      disabled: true,
    });
    expect(updated.body.disabled).toBe(true);
    const { location } = await signInPage(await signIn(runtime, fixture.alice));
    expect(`${location.origin}${location.pathname}`).toBe(`${TEST_ORIGIN}/error`);
    expect((await exchangeCode(backend(runtime), pending)).status).toBeGreaterThanOrEqual(400);
    const refreshed = await formPost(backend(runtime), "/api/auth/oauth2/token", {
      grant_type: "refresh_token",
      refresh_token: tokens.refresh_token,
      client_id: NTSCOUT_CLIENT_ID,
    });
    expect(refreshed.status).toBeGreaterThanOrEqual(400);
    expect((await browser(runtime).get(`/api/v1/oauth/clients/${NTSCOUT_CLIENT_ID}/public`)).status).toBe(404);
    const events = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.client.updated"));
    expect(events[0]?.metadata).toEqual({ fields: "disabled", disabled: true, revokedRefreshTokens: 1 });
  });

  test("P7 the public client card shows name, URI and icon only", async () => {
    const card = await browser(runtime).get<Record<string, unknown>>(
      `/api/v1/oauth/clients/${NTSCOUT_CLIENT_ID}/public`
    );
    expect(card.status).toBe(200);
    expect(card.body).toEqual({ clientId: NTSCOUT_CLIENT_ID, name: "NTScout", uri: null, icon: null });
    expect((await browser(runtime).get("/api/v1/oauth/clients/nobody/public")).status).toBe(404);
  });
});

async function verify(token: string): Promise<string> {
  try {
    await oauth().verifier.verify(token);
    return "ok";
  } catch (error) {
    if (error instanceof DomainError) return error.code;
    throw error;
  }
}

async function freshTokens() {
  const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
  const response = await exchangeCode(backend(runtime), flow);
  expect(response.status).toBe(200);
  return response.body;
}

describe("signing keys", () => {
  test("SEC-35 bootstrap creates exactly one key and 20 concurrent first token requests keep it alone", async () => {
    await runtime.connection.db.delete(schema.jwks);
    const kid = await ensureSigningKey(runtime.auth, oauth());
    expect(await ensureSigningKey(runtime.auth, oauth())).toBe(kid);
    const flows = [];
    for (let index = 0; index < 20; index += 1) {
      flows.push(await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id }));
    }
    const responses = await Promise.all(flows.map(flow => exchangeCode(backend(runtime), flow)));
    expect(responses.every(response => response.status === 200)).toBe(true);
    const keys = await runtime.connection.db.select({ id: schema.jwks.id }).from(schema.jwks);
    expect(keys.map(key => key.id)).toEqual([kid]);
    expect(new Set(responses.map(response => decodeJwt(response.body.access_token).header.kid))).toEqual(
      new Set([kid])
    );
  });

  test("P9 scheduled rotation: new key signs at once, the old token stays valid, the old key leaves after 24 h", async () => {
    const before = await freshTokens();
    const oldKid = String(decodeJwt(before.access_token).header.kid);
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const rotated = await admin.post<{ previousKid: string | null; currentKid: string }>(
      "/api/v1/oauth/signing-keys/rotate",
      { reason: "scheduled" }
    );
    expect(rotated.status).toBe(200);
    expect(rotated.body.previousKid).toBe(oldKid);
    expect(rotated.body.currentKid).not.toBe(oldKid);
    const [event] = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.signing_key.rotated"));
    expect(event?.metadata).toEqual({
      reason: "scheduled",
      previousKid: oldKid,
      currentKid: rotated.body.currentKid,
      withdrawnKeys: 0,
    });

    const after = await freshTokens();
    expect(decodeJwt(after.access_token).header.kid).toBe(rotated.body.currentKid);
    expect(await verify(after.access_token)).toBe("ok");
    expect(await verify(before.access_token)).toBe("ok");
    const listed = await admin.get<{ items: { kid: string; active: boolean }[] }>("/api/v1/oauth/signing-keys");
    expect(listed.body.items.find(key => key.active)?.kid).toBe(rotated.body.currentKid);
    const jwks = await backend(runtime).get<{ keys: { kid: string }[] }>("/api/auth/jwks");
    expect(jwks.body.keys.map(key => key.kid)).toContain(oldKid);

    setSystemTime(new Date(Date.now() + 24 * HOUR + 60_000));
    const later = await backend(runtime).get<{ keys: { kid: string }[] }>("/api/auth/jwks");
    expect(later.body.keys.map(key => key.kid)).not.toContain(oldKid);
    expect(later.body.keys.map(key => key.kid)).toContain(rotated.body.currentKid);
  });

  test("SEC-35 V2-03 emergency rotation withdraws the compromised key at once", async () => {
    // One published key, whatever the previous tests rotated.
    await runtime.connection.db.delete(schema.jwks);
    await ensureSigningKey(runtime.auth, oauth());
    const before = await freshTokens();
    const oldKid = String(decodeJwt(before.access_token).header.kid);
    // The leak: the private part of the live key, decrypted from its row.
    const [row] = await runtime.connection.db.select().from(schema.jwks).where(eq(schema.jwks.id, oldKid));
    const context = await runtime.auth.$context;
    const leaked = (await importJWK(
      JSON.parse(await symmetricDecrypt({ key: context.secretConfig, data: JSON.parse(String(row?.privateKey)) })),
      "ES256"
    )) as CryptoKey;
    const forge = () => {
      const iat = Math.floor(Date.now() / 1000);
      return new SignJWT({
        ...decodeJwt(before.access_token).payload,
        jti: crypto.randomUUID().replaceAll("-", ""),
        iat,
        exp: iat + 900,
      })
        .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: oldKid })
        .sign(leaked);
    };
    const policies = async (token: string) =>
      (
        await backend(runtime).get(
          `/api/v1/iam/effective-policies?organization_id=${fixture.acme.id}&service=ntscout`,
          { headers: { authorization: `Bearer ${token}` } }
        )
      ).status;
    // Control: before the rotation the leaked key is as good as the server's.
    expect(await policies(await forge())).toBe(200);

    const admin = await elevatedAdmin(runtime, fixture.admin);
    const rotated = await admin.post<{ previousKid: string | null; currentKid: string }>(
      "/api/v1/oauth/signing-keys/rotate",
      { reason: "emergency" }
    );
    expect(rotated.status).toBe(200);
    expect(rotated.body.previousKid).toBe(oldKid);
    const [event] = await runtime.connection.db
      .select()
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.signing_key.rotated"));
    expect(event?.metadata).toEqual({
      reason: "emergency",
      previousKid: oldKid,
      currentKid: rotated.body.currentKid,
      withdrawnKeys: 1,
    });

    // Out of the JWKS, the listing and the verifier, for tokens forged before or after the rotation.
    const jwks = await backend(runtime).get<{ keys: { kid: string }[] }>("/api/auth/jwks");
    expect(jwks.body.keys.map(key => key.kid)).toEqual([rotated.body.currentKid]);
    const listed = await admin.get<{ items: { kid: string }[] }>("/api/v1/oauth/signing-keys");
    expect(listed.body.items.map(key => key.kid)).toEqual([rotated.body.currentKid]);
    expect(await verify(before.access_token)).toBe("INVALID_TOKEN");
    expect(await policies(await forge())).toBe(401);
    expect(await policies(before.access_token)).toBe(401);

    // The new key signs and verifies.
    const after = await freshTokens();
    expect(decodeJwt(after.access_token).header.kid).toBe(rotated.body.currentKid);
    expect(await verify(after.access_token)).toBe("ok");
    expect(await policies(after.access_token)).toBe(200);
  });

  test("SEC-35 lazy rotation at 90 days: a new key signs once the current one expires", async () => {
    const before = await freshTokens();
    const oldKid = decodeJwt(before.access_token).header.kid;
    setSystemTime(new Date(Date.now() + 91 * DAY));
    // The session of the fixture expired with the clock: sign in again.
    fixture = await prepareOAuthWorld(runtime);
    const after = await freshTokens();
    expect(decodeJwt(after.access_token).header.kid).not.toBe(oldKid);
    expect(await verify(after.access_token)).toBe("ok");
  });
});
