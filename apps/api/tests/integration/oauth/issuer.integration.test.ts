// SEC-01 (audit finding 1): the issuer is AUTH_BASE_URL everywhere. The API listens on a real port and
// every request reaches it as `http://127.0.0.1:<port>` with `Host: internal:8080` and
// `X-Forwarded-Proto: http`, like behind the TLS proxy; nothing may follow the request's host or scheme.
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { DomainError } from "@neotamia/ntauth-database";
import { createTestHttpClient } from "@neotamia/ntauth-test-utils";
import { Glob } from "bun";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { TEST_ISSUER, TEST_ORIGIN } from "../../support/env";
import {
  POST_LOGOUT_URI,
  createOAuthRuntime,
  decodeJwt,
  exchangeCode,
  formPost,
  prepareOAuthWorld,
  runAuthorization,
  type OAuthFixture,
} from "./support";

let runtime: Runtime;
let fixture: OAuthFixture;
let server: ReturnType<typeof Bun.serve>;

beforeAll(async () => {
  runtime = await createOAuthRuntime();
  fixture = await prepareOAuthWorld(runtime);
  server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: request => runtime.app.handle(request) });
});
afterAll(async () => {
  await server.stop(true);
  await runtime.close();
});

/** A client whose requests go over TCP to 127.0.0.1 with a foreign Host and scheme. */
function behindProxy(origin = TEST_ORIGIN) {
  const base = `http://127.0.0.1:${server.port}`;
  return createTestHttpClient(
    {
      async handle(request) {
        const headers = new Headers(request.headers);
        headers.set("host", "internal:8080");
        headers.set("x-forwarded-proto", "http");
        headers.set("x-forwarded-host", "internal:8080");
        const body = request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer();
        return fetch(request.url, { method: request.method, headers, body, redirect: "manual" });
      },
    },
    { baseUrl: base, origin }
  );
}

describe("SEC-01 canonical issuer", () => {
  test("SEC-01 a full PKCE flow behind a proxy issues, verifies, revokes and logs out with AUTH_BASE_URL", async () => {
    const browserClient = behindProxy();
    const flow = await runAuthorization(browserClient, fixture.alice, { select: fixture.acme.id });
    expect(flow.callback.searchParams.get("iss")).toBe(TEST_ISSUER);
    const backend = behindProxy("https://ntscout.example.test");
    const tokens = await exchangeCode(backend, flow);
    expect(tokens.status).toBe(200);
    expect(decodeJwt(tokens.body.access_token).payload.iss).toBe(TEST_ISSUER);
    expect(decodeJwt(tokens.body.id_token).payload.iss).toBe(TEST_ISSUER);

    const userinfo = await backend.get("/api/auth/oauth2/userinfo", {
      headers: { authorization: `Bearer ${tokens.body.access_token}` },
    });
    expect(userinfo.status).toBe(200);
    const verifier = oauthBindingOf(runtime.auth)?.runtime.verifier;
    expect((await verifier?.verify(tokens.body.access_token))?.claims.organization_id).toBe(fixture.acme.id);

    const revoked = await formPost(backend, "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token: tokens.body.access_token,
      token_type_hint: "access_token",
    });
    expect(revoked.status).toBe(200);
    const refused = await verifier?.verify(tokens.body.access_token).then(
      () => "ok",
      (error: unknown) => (error instanceof DomainError ? error.code : "error")
    );
    expect(refused).toBe("INVALID_TOKEN");

    const params = new URLSearchParams({
      id_token_hint: tokens.body.id_token,
      post_logout_redirect_uri: POST_LOGOUT_URI,
    });
    const logout = await browserClient.get(`/api/auth/oauth2/end-session?${params}`);
    expect(logout.status).toBe(302);
    expect(logout.headers.get("location")?.startsWith(POST_LOGOUT_URI)).toBe(true);
  });

  test("SEC-01 discovery returns the same issuer whatever the Host and the scheme", async () => {
    for (const path of ["/api/auth/.well-known/openid-configuration", "/.well-known/openid-configuration"]) {
      const response = await behindProxy().get<{ issuer: string; jwks_uri: string }>(path);
      expect(response.body.issuer).toBe(TEST_ISSUER);
      expect(response.body.jwks_uri).toBe(`${TEST_ISSUER}/jwks`);
    }
  });

  test("SEC-01 no code under src/auth builds an issuer or a public URL from the request", async () => {
    const offenders: string[] = [];
    for await (const file of new Glob("src/auth/**/*.ts").scan({ cwd: `${import.meta.dir}/../../..` })) {
      const text = await Bun.file(`${import.meta.dir}/../../../${file}`).text();
      if (/oauthIssuer|new URL\(request\.url\)\.origin|x-forwarded-(proto|host)/i.test(text)) offenders.push(file);
    }
    expect(offenders).toEqual([]);
  });
});
