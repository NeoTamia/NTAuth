// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: cache and refusal order is what these tests check.
// `@neotamia/elysia-auth` (lot L5) against NTAuth's own token format and against tokens issued by
// the real flow of lot L4, with effective policies served by lot L3 (SEC-02, SEC-19).
//
// The API does not declare the package (lots add no dependency): it is imported from its sources,
// which resolve `jose`, `elysia` and `@neotamia/permissions` from the package's own directory.
import { afterAll, beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { NTSCOUT_AUDIENCE, NTSCOUT_SERVICE } from "@neotamia/permissions";
import { SignJWT, generateKeyPair } from "jose";
import type { Runtime } from "@/runtime";
import {
  NTAuthError,
  createNTAuthVerifier,
  type NTAuthFetch,
  type NTAuthOptions,
} from "../../../../packages/elysia-auth/src/index";
import { createResourceServer } from "../../../../tooling/e2e/resource-server/app";
import { createTestAccessTokens } from "../support/access-token";
import { TEST_ISSUER, TEST_ORIGIN } from "../support/env";
import {
  backend,
  browser,
  createOAuthRuntime,
  elevatedAdmin,
  exchangeCode,
  prepareOAuthWorld,
  runAuthorization,
} from "./oauth/support";

const ORGANIZATION_ID = "5b0c2f4e-8d1a-4c3b-9e7f-1a2b3c4d5e6f";

async function refusalCode(work: Promise<unknown>): Promise<string> {
  try {
    await work;
  } catch (error) {
    if (error instanceof NTAuthError) return error.code;
    throw error;
  }
  return "accepted";
}

function payloadOf(token: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString());
}

describe("SEC-02 elysia-auth accepts the API's token format with baseUrl only", () => {
  // The socle's double signs exactly the claims of AccessTokenClaimsSchema, with the API's issuer
  // (AUTH_BASE_URL = <origin>/api/auth) and header `typ: at+jwt`.
  test("a token of the contract format is accepted without the issuer option and refused with another", async () => {
    const tokens = await createTestAccessTokens(TEST_ISSUER);
    const jwks = { keys: [{ ...tokens.publicJwk, kid: "test", alg: "ES256" }] };
    const token = await tokens.sign({
      sub: "user_1",
      aud: [NTSCOUT_AUDIENCE, `${TEST_ISSUER}/oauth2/userinfo`],
      azp: "ntscout-web",
      client_id: "ntscout-web",
      sid: "session_1",
      organization_id: ORGANIZATION_ID,
      service: NTSCOUT_SERVICE,
      scope: "openid ntscout:access",
    });
    const options: NTAuthOptions = { baseUrl: TEST_ORIGIN, audience: NTSCOUT_AUDIENCE, service: NTSCOUT_SERVICE, jwks };

    await expect(tokens.verifier.verify(token)).resolves.toBeDefined();
    expect((await createNTAuthVerifier(options).verifyAccessToken(token)).iss).toBe(TEST_ISSUER);
    expect(
      await refusalCode(createNTAuthVerifier({ ...options, issuer: "https://autre" }).verifyAccessToken(token))
    ).toBe("INVALID_TOKEN");
  });
});

/**
 * An access token issued by the real PKCE flow on `runtime` (seeded NTScout client and resource,
 * Alice with an active membership and service grant in Acme, a policy allowing
 * `ntscout:report:read` on `ntscout:report:*` attached to her, then authorize, sign-in with
 * `oauth_query`, organization selection, consent and code exchange), and a function that
 * deactivates that policy through the IAM API so that `effective-policies` stops allowing the read.
 */
async function issueRealNtscoutAccess(
  runtime: Runtime
): Promise<{ accessToken: string; revokeReportRead(): Promise<void> }> {
  const fixture = await prepareOAuthWorld(runtime);
  // The seed makes the first platform administrator the owner of the ntscout service.
  const admin = await elevatedAdmin(runtime, fixture.admin);
  for (const [kind, identifier] of [
    ["action", "ntscout:report:read"],
    ["resource", "ntscout:report:*"],
  ] as const) {
    const entry = await admin.post("/api/v1/services/ntscout/catalog", { kind, identifier });
    if (entry.status !== 201) throw new Error(`catalogue entry failed: ${entry.status} ${entry.text}`);
  }
  const policy = await admin.post<{ id: string }>(`/api/v1/organizations/${fixture.acme.id}/policies`, {
    service: NTSCOUT_SERVICE,
    name: "Lecture des rapports",
    document: {
      version: "2026-01-01",
      statements: [
        { sid: "ReadReports", effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] },
      ],
    },
  });
  if (policy.status !== 201) throw new Error(`policy creation failed: ${policy.status} ${policy.text}`);
  const attached = await admin.post(`/api/v1/policies/${policy.body.id}/attachments`, {
    principal: { type: "user", userId: fixture.alice.id },
  });
  if (attached.status !== 201) throw new Error(`attachment failed: ${attached.status} ${attached.text}`);

  const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
  const tokens = await exchangeCode(backend(runtime), flow);
  if (tokens.status !== 200) throw new Error(`code exchange failed: ${tokens.status}`);
  return {
    accessToken: tokens.body.access_token,
    async revokeReportRead() {
      const updated = await admin.patch(`/api/v1/policies/${policy.body.id}`, { status: "inactive" });
      if (updated.status !== 200) throw new Error(`policy deactivation failed: ${updated.status} ${updated.text}`);
    },
  };
}

describe("SEC-02 and SEC-19 against tokens issued by the real flow", () => {
  let runtime: Runtime;
  let access: { accessToken: string; revokeReportRead(): Promise<void> };
  const requested: string[] = [];
  // Every call the package makes reaches the API in process, at the public origin.
  const fetchApi: NTAuthFetch = async (input, init) => {
    const request = new Request(input, init);
    requested.push(request.url);
    return runtime.app.handle(request);
  };
  const options = (): NTAuthOptions => ({
    baseUrl: TEST_ORIGIN,
    audience: NTSCOUT_AUDIENCE,
    service: NTSCOUT_SERVICE,
    fetch: fetchApi,
  });

  beforeAll(async () => {
    runtime = await createOAuthRuntime();
    access = await issueRealNtscoutAccess(runtime);
  });

  afterAll(async () => {
    setSystemTime();
    await runtime?.close();
  });

  test("the real token is accepted without the issuer option and the JWKS comes from <origin>/api/auth/jwks", async () => {
    requested.length = 0;
    const context = await createNTAuthVerifier(options()).authenticate(
      new Request("https://ntscout.example.test/", { headers: { authorization: `Bearer ${access.accessToken}` } })
    );
    expect(context.claims.iss).toBe(TEST_ISSUER);
    expect(requested).toContain(`${TEST_ORIGIN}/api/auth/jwks`);
    expect(requested.some(url => url.startsWith(`${TEST_ORIGIN}/api/v1/iam/effective-policies?`))).toBe(true);
    expect(context.can("ntscout:report:read", "ntscout:report:42").allowed).toBe(true);
  });

  test("the same token is refused with another issuer, audience or service", async () => {
    for (const change of [
      { issuer: "https://autre" },
      { audience: "urn:neotamia:service:other" },
      { service: "other" },
    ]) {
      expect(
        await refusalCode(createNTAuthVerifier({ ...options(), ...change }).verifyAccessToken(access.accessToken))
      ).toBe("INVALID_TOKEN");
    }
  });

  test("a foreign key, alg HS256 and an expiry beyond the tolerance are refused", async () => {
    const claims = payloadOf(access.accessToken);
    const verifier = createNTAuthVerifier(options());
    const { privateKey } = await generateKeyPair("ES256");
    const kid = JSON.parse(Buffer.from(access.accessToken.split(".")[0] ?? "", "base64url").toString()).kid;
    const foreign = await new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid }).sign(privateKey);
    const hs256 = await new SignJWT(claims)
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt", kid })
      .sign(new TextEncoder().encode("x".repeat(32)));
    expect(await refusalCode(verifier.verifyAccessToken(foreign))).toBe("INVALID_TOKEN");
    expect(await refusalCode(verifier.verifyAccessToken(hs256))).toBe("INVALID_TOKEN");

    setSystemTime(new Date((Number(claims.exp) + 6) * 1000));
    try {
      expect(await refusalCode(verifier.verifyAccessToken(access.accessToken))).toBe("INVALID_TOKEN");
    } finally {
      setSystemTime();
    }
  });

  test("the resource server serves GET /reports/:id to the token's subject", async () => {
    const response = await createResourceServer(options()).handle(
      new Request("http://ntscout.test/reports/42", { headers: { authorization: `Bearer ${access.accessToken}` } })
    );
    expect(response.status).toBe(200);
  });

  test("SEC-19 a revoked policy is refused within policyCacheTtlMs + 1 s (real clock)", async () => {
    const ttl = 500;
    const server = createResourceServer({ ...options(), policyCacheTtlMs: ttl });
    const read = () =>
      server.handle(
        new Request("http://ntscout.test/reports/42", { headers: { authorization: `Bearer ${access.accessToken}` } })
      );
    expect((await read()).status).toBe(200);
    await access.revokeReportRead();
    const revokedAt = performance.now();
    let status = 200;
    while (status === 200 && performance.now() - revokedAt < ttl + 1_000) {
      await Bun.sleep(50);
      status = (await read()).status;
    }
    expect(status).toBe(403);
    expect(performance.now() - revokedAt).toBeLessThan(ttl + 1_000);
  });
});
