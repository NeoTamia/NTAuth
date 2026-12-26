// Low findings of the v2 security audit on the OAuth protocol layer (V2-06, V2-12, V2-13, V2-14).
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { NTSCOUT_AUDIENCE } from "@neotamia/permissions";
import { eq } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { oauthBindingOf } from "@/auth/oauth";
import {
  backend,
  browser,
  createOAuthRuntime,
  decodeJwt,
  elevatedAdmin,
  exchangeCode,
  formPost,
  prepareOAuthWorld,
  REDIRECT_URI,
  auditActions,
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

async function accessToken(): Promise<string> {
  const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
  const tokens = await exchangeCode(backend(runtime), flow);
  expect(tokens.status).toBe(200);
  return tokens.body.access_token;
}

const userinfo = async (authorization: string) =>
  (await backend(runtime).get("/api/auth/oauth2/userinfo", { headers: { authorization } })).status;

describe("V2-13 userinfo Authorization header", () => {
  test("SEC-24 V2-13 a bare token or another scheme is refused, for a suspended user too", async () => {
    const token = await accessToken();
    expect(await userinfo(`Bearer ${token}`)).toBe(200);
    for (const header of [token, `DPoP ${token}`, `Basic ${token}`, "Bearer", `Bearer  ${token} x`]) {
      expect({ header: header.slice(0, 12), status: await userinfo(header) }).toEqual({
        header: header.slice(0, 12),
        status: 401,
      });
    }
    await setUserStatus(runtime, fixture.alice.id, "suspended");
    expect(await userinfo(`Bearer ${token}`)).toBe(401);
    expect(await userinfo(token)).toBe(401);
  });

  test("SEC-24 V2-13 a revoked access token is refused whatever the header shape", async () => {
    const token = await accessToken();
    const revoked = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token,
      token_type_hint: "access_token",
    });
    expect(revoked.status).toBe(200);
    expect(await userinfo(`Bearer ${token}`)).toBe(401);
    expect(await userinfo(token)).toBe(401);
  });
});

describe("V2-06 client of token and revocation requests", () => {
  const CLIENT = {
    name: "RP",
    type: "confidential",
    service: "ntscout",
    redirectUris: [REDIRECT_URI],
    postLogoutRedirectUris: ["https://ntscout.example.test/"],
    scopes: ["openid", "profile", "email", "offline_access", "ntscout:access"],
  } as const;
  const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`;
  const post = (path: string, authorization: string, fields: Record<string, string>) =>
    backend(runtime).request<{ access_token?: string; error?: string }>(path, {
      method: "POST",
      body: new URLSearchParams(fields).toString(),
      headers: { "content-type": "application/x-www-form-urlencoded", authorization },
    });

  test("SEC-34 V2-06 a body client_id that differs from the Basic client is refused", async () => {
    const admin = await elevatedAdmin(runtime, fixture.admin);
    const victim = await admin.post<{ clientSecret: string }>("/api/v1/oauth-clients", {
      ...CLIENT,
      clientId: "v2-06-victim",
    });
    const attacker = await admin.post<{ clientSecret: string }>("/api/v1/oauth-clients", {
      ...CLIENT,
      clientId: "v2-06-attacker",
    });
    expect([victim.status, attacker.status]).toEqual([201, 201]);
    const flow = await runAuthorization(browser(runtime), fixture.alice, {
      clientId: "v2-06-victim",
      select: fixture.acme.id,
    });
    const exchanged = await post("/api/auth/oauth2/token", basic("v2-06-victim", victim.body.clientSecret), {
      grant_type: "authorization_code",
      code: flow.code,
      redirect_uri: REDIRECT_URI,
      code_verifier: flow.prepared.verifier,
      resource: NTSCOUT_AUDIENCE,
    });
    const token = String(exchanged.body.access_token);
    const jti = String(decodeJwt(token).payload.jti);
    const attackerBasic = basic("v2-06-attacker", attacker.body.clientSecret);

    const revoke = await post("/api/auth/oauth2/revoke", attackerBasic, {
      token,
      token_type_hint: "access_token",
      client_id: "v2-06-victim",
    });
    expect(revoke.status).toBe(400);
    expect(revoke.body.error).toBe("invalid_request");
    const revocations = await runtime.connection.db
      .select()
      .from(schema.oauthTokenRevocations)
      .where(eq(schema.oauthTokenRevocations.jti, jti));
    expect(revocations).toEqual([]);
    expect(await userinfo(`Bearer ${token}`)).toBe(200);

    const own = await runAuthorization(browser(runtime), fixture.alice, {
      clientId: "v2-06-attacker",
      select: fixture.acme.id,
    });
    const issued = await post("/api/auth/oauth2/token", attackerBasic, {
      grant_type: "authorization_code",
      code: own.code,
      redirect_uri: REDIRECT_URI,
      code_verifier: own.prepared.verifier,
      resource: NTSCOUT_AUDIENCE,
      client_id: "v2-06-victim",
    });
    expect(issued.status).toBe(400);
    expect(issued.body.error).toBe("invalid_request");
    const audited = await runtime.connection.db
      .select({ clientId: schema.auditEvents.clientId })
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.token.issued"));
    expect(audited.map(row => row.clientId)).toEqual(["v2-06-victim"]);
  });
});

describe("V2-12 disabling a client", () => {
  test("SEC-34 V2-12 a disabled client loses its families and its access tokens, re-enabling revives no family", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    const policies = async (token: string) =>
      (
        await backend(runtime).get(
          `/api/v1/iam/effective-policies?organization_id=${fixture.acme.id}&service=ntscout`,
          {
            headers: { authorization: `Bearer ${token}` },
          }
        )
      ).status;
    expect(await policies(tokens.access_token)).toBe(200);

    const admin = await elevatedAdmin(runtime, fixture.admin);
    expect((await admin.patch("/api/v1/oauth-clients/ntscout", { disabled: true })).status).toBe(200);
    const live = await runtime.connection.db
      .select({ revoked: schema.oauthRefreshToken.revoked })
      .from(schema.oauthRefreshToken)
      .where(eq(schema.oauthRefreshToken.clientId, "ntscout"));
    expect(live.filter(row => row.revoked === null)).toEqual([]);
    expect(await policies(tokens.access_token)).toBe(401);
    const verifier = oauthBindingOf(runtime.auth)?.runtime.verifier;
    expect(
      await verifier?.verify(tokens.access_token).then(
        () => "ok",
        () => "refused"
      )
    ).toBe("refused");
    const [event] = await runtime.connection.db
      .select({ metadata: schema.auditEvents.metadata })
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.client.updated"));
    expect(event?.metadata).toMatchObject({ disabled: true, revokedRefreshTokens: 1 });

    expect((await admin.patch("/api/v1/oauth-clients/ntscout", { disabled: false })).status).toBe(200);
    // The family is gone for good. (A session-bound access token is checked against the client
    // again, so it lives on for what is left of its 15 minutes.)
    expect((await refresh(backend(runtime), tokens.refresh_token)).body.error).toBe("invalid_grant");
  });
});

describe("V2-14 client bytes in audit events", () => {
  const count = async (action: string) => (await auditActions(runtime)).filter(name => name === action).length;

  test("SEC-27 V2-14 a NUL in token_type_hint does not cost the revocation its audit event", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    const before = await count("oauth.token.revoked");
    const revoked = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token: tokens.refresh_token,
      token_type_hint: "refresh_token\u0000",
    });
    expect(revoked.status).toBe(200);
    expect((await refresh(backend(runtime), tokens.refresh_token)).body.error).toBe("invalid_grant");
    expect(await count("oauth.token.revoked")).toBe(before + 1);
    const [event] = await runtime.connection.db
      .select({ metadata: schema.auditEvents.metadata })
      .from(schema.auditEvents)
      .where(eq(schema.auditEvents.action, "oauth.token.revoked"));
    expect(event?.metadata).toEqual({ tokenType: "unknown" });
  });

  test("SEC-27 V2-14 a NUL or a lone surrogate in prompt does not cost the denied authorize its event", async () => {
    for (const prompt of ["bogus\u0000", "bogus\uD800"]) {
      const before = await count("oauth.authorize");
      await runAuthorization(browser(runtime), fixture.alice, { organizationId: fixture.acme.id, prompt }).catch(
        () => undefined
      );
      expect({ prompt: JSON.stringify(prompt), written: (await count("oauth.authorize")) - before }).toEqual({
        prompt: JSON.stringify(prompt),
        written: 1,
      });
    }
  });
});
