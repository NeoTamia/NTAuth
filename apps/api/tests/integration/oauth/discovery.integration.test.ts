// Discovery, JWKS and the /api/auth surface of the OAuth lot (spec 1.5, SEC-17, SEC-35 caching).
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { OAUTH_AUTH_PATHS } from "@/auth/oauth/config";
import { CORE_AUTH_PATHS, createAuthPathMatcher } from "@/auth/paths";
import type { Runtime } from "@/runtime";
import { TEST_ISSUER } from "../../support/env";
import {
  backend,
  browser,
  createOAuthRuntime,
  exchangeCode,
  prepareOAuthWorld,
  runAuthorization,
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

const DISCOVERY = [
  "/api/auth/.well-known/openid-configuration",
  "/.well-known/openid-configuration",
  "/.well-known/oauth-authorization-server/api/auth",
];

describe("discovery and JWKS", () => {
  test("8.2 discovery is exact and announces no closed endpoint (SEC-17)", async () => {
    const response = await backend(runtime).get<Record<string, unknown>>(DISCOVERY[0] ?? "");
    expect(response.status).toBe(200);
    const document = response.body;
    expect(document).toMatchObject({
      issuer: TEST_ISSUER,
      authorization_endpoint: `${TEST_ISSUER}/oauth2/authorize`,
      token_endpoint: `${TEST_ISSUER}/oauth2/token`,
      userinfo_endpoint: `${TEST_ISSUER}/oauth2/userinfo`,
      revocation_endpoint: `${TEST_ISSUER}/oauth2/revoke`,
      end_session_endpoint: `${TEST_ISSUER}/oauth2/end-session`,
      jwks_uri: `${TEST_ISSUER}/jwks`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      id_token_signing_alg_values_supported: ["ES256"],
      authorization_response_iss_parameter_supported: true,
      token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    });
    expect(document.scopes_supported).toEqual(["openid", "profile", "email", "offline_access", "ntscout:access"]);
    for (const key of ["introspection_endpoint", "registration_endpoint", "dpop_signing_alg_values_supported"]) {
      expect(Object.hasOwn(document, key)).toBe(false);
    }
  });

  test("SEC-17 the three discovery documents agree, and every announced endpoint exists", async () => {
    const documents = await Promise.all(DISCOVERY.map(path => backend(runtime).get<Record<string, unknown>>(path)));
    for (const document of documents) {
      expect(document.status).toBe(200);
      expect(document.headers.get("content-type")).toContain("application/json");
      expect(document.body.issuer).toBe(TEST_ISSUER);
      expect(document.body.token_endpoint).toBe(`${TEST_ISSUER}/oauth2/token`);
    }
    const document = documents[0]?.body ?? {};
    for (const key of Object.keys(document).filter(name => name.endsWith("_endpoint") || name === "jwks_uri")) {
      const url = new URL(String(document[key]));
      const method = ["token_endpoint", "revocation_endpoint"].includes(key) ? "POST" : "GET";
      const response = await runtime.app.handle(new Request(url, { method, headers: { origin: url.origin } }));
      expect({ key, status: response.status }).not.toEqual({ key, status: 404 });
    }
  });

  test("SEC-35 discovery and JWKS are publicly cached with an ETag; If-None-Match answers 304", async () => {
    for (const path of [...DISCOVERY, "/api/auth/jwks"]) {
      const first = await backend(runtime).get(path);
      expect(first.headers.get("cache-control")).toBe("public, max-age=300, stale-while-revalidate=60");
      const etag = first.headers.get("etag");
      expect(etag).toMatch(/^"[A-Za-z0-9_-]+"$/);
      const again = await backend(runtime).get(path, { headers: { "if-none-match": `W/${etag}` } });
      expect(again.status).toBe(304);
    }
  });

  test("SEC-35 JWKS publishes public ES256 keys only, with a kid", async () => {
    // A token makes sure a key exists.
    const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
    expect((await exchangeCode(backend(runtime), flow)).status).toBe(200);
    const jwks = await backend(runtime).get<{ keys: Record<string, unknown>[] }>("/api/auth/jwks");
    expect(jwks.body.keys.length).toBeGreaterThan(0);
    for (const key of jwks.body.keys) {
      expect(key).toMatchObject({ alg: "ES256", kty: "EC", crv: "P-256" });
      expect(typeof key.kid).toBe("string");
      expect(Object.hasOwn(key, "d")).toBe(false);
    }
  });

  test("SEC-17 every Better Auth endpoint outside the whitelist answers 404, OAuth ones included", async () => {
    const allowed = createAuthPathMatcher([...CORE_AUTH_PATHS, ...OAUTH_AUTH_PATHS]);
    const endpoints = Object.values(
      runtime.auth.api as Record<string, { path?: string; options?: { method?: unknown } }>
    );
    let checked = 0;
    for (const endpoint of endpoints) {
      if (!endpoint.path || endpoint.path === "/:virtual") continue;
      const path = endpoint.path.replaceAll(/:[A-Za-z_]+/g, "x");
      const declared = endpoint.options?.method;
      const methods = (Array.isArray(declared) ? declared : [declared ?? "GET"]).filter(
        (method): method is string => typeof method === "string" && method !== "*"
      );
      for (const method of methods.length > 0 ? methods : ["GET", "POST"]) {
        if (allowed(method, path)) continue;
        const response = await runtime.app.handle(
          new Request(`${TEST_ISSUER}${path}`, { method, headers: { origin: new URL(TEST_ISSUER).origin } })
        );
        expect({ method, path, status: response.status }).toEqual({ method, path, status: 404 });
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(20);
    for (const path of [
      "/oauth2/register",
      "/oauth2/introspect",
      "/token",
      "/oauth2/public-client",
      "/admin/oauth2/create-client",
    ]) {
      const response = await runtime.app.handle(new Request(`${TEST_ISSUER}${path}`, { method: "POST" }));
      expect(response.status).toBe(404);
    }
  });
});
