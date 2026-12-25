// Protocol scenarios of spec 8.2 (negative cases) and SEC-21, ported from
// old:apps/api/tests/integration/auth/oauth-provider.integration.test.ts. Time moves with
// `setSystemTime`, which Better Auth and the NTAuth checks both read.
// oxlint-disable eslint/no-await-in-loop -- protocol steps run one after another on purpose.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { DomainError, schema } from "@neotamia/ntauth-database";
import { MINUTE, SECOND, DAY } from "@neotamia/ntauth-test-utils";
import { eq } from "drizzle-orm";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../../support/env";
import {
  REDIRECT_URI,
  backend,
  browser,
  createOAuthRuntime,
  decodeJwt,
  exchangeCode,
  formPost,
  insertPublicClient,
  nextLocation,
  prepareOAuthWorld,
  refresh,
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

function later(milliseconds: number): void {
  setSystemTime(new Date(Date.now() + milliseconds));
}

async function verifyCode(token: string): Promise<string> {
  try {
    await oauthBindingOf(runtime.auth)?.runtime.verifier.verify(token);
    return "ok";
  } catch (error) {
    if (error instanceof DomainError) return error.code;
    throw error;
  }
}

/** Authorization requests the server must not redirect to the client (error page instead). */
async function errorPage(options: Parameters<typeof signInPage>[1]) {
  const client = await signIn(runtime, fixture.alice);
  const { location } = await signInPage(client, options);
  return location;
}

describe("8.2 authorization request", () => {
  test("SEC-34 unknown and disabled clients get the NTAuth error page, never a redirect", async () => {
    const unknown = await errorPage({ clientId: "nobody" });
    expect(`${unknown.origin}${unknown.pathname}`).toBe(`${TEST_ORIGIN}/error`);
    expect(unknown.searchParams.get("error")).toBe("invalid_client");
    await runtime.connection.db
      .update(schema.oauthClient)
      .set({ disabled: true })
      .where(eq(schema.oauthClient.clientId, "ntscout"));
    const disabled = await errorPage({});
    expect(`${disabled.origin}${disabled.pathname}`).toBe(`${TEST_ORIGIN}/error`);
  });

  test("SEC-21 redirect URI compared exactly: unregistered, trailing slash, extra query, fragment", async () => {
    for (const redirectUri of [
      "https://evil.example.test/auth/callback",
      `${REDIRECT_URI}/`,
      `${REDIRECT_URI}?next=1`,
      `${REDIRECT_URI}#fragment`,
    ]) {
      const location = await errorPage({ redirectUri });
      expect(location.origin).toBe(TEST_ORIGIN);
      expect(location.searchParams.get("error")).toBeTruthy();
    }
  });

  test("SEC-21 response_type=token, missing PKCE and plain PKCE are refused", async () => {
    // Client and redirect URI are valid, so the error goes back to the client, in the fragment as the
    // implicit response mode wants (OIDC Core 5); never a token.
    const token = await errorPage({ extra: { response_type: "token" } });
    expect(new URLSearchParams(token.hash.slice(1)).get("error")).toBe("unsupported_response_type");
    expect(token.searchParams.get("code")).toBeNull();
    for (const pkce of ["none", "plain"] as const) {
      const location = await errorPage({ pkce });
      expect(`${location.origin}${location.pathname}`).toBe(REDIRECT_URI);
      expect(location.searchParams.get("error")).toBe("invalid_request");
    }
  });

  test("SEC-21 unknown scope, scope not allowed to the client, foreign or unlinked resource", async () => {
    const unknown = await errorPage({ scope: "openid ntscout:access admin" });
    expect(unknown.searchParams.get("error")).toBe("invalid_scope");
    await insertPublicClient(runtime, { clientId: "narrow", scopes: ["openid", "ntscout:access"] });
    const narrow = await errorPage({ clientId: "narrow", scope: "openid offline_access ntscout:access" });
    expect(narrow.searchParams.get("error")).toBe("invalid_scope");
    const foreign = await errorPage({ resource: "urn:neotamia:service:other" });
    expect(foreign.searchParams.get("error")).toBe("invalid_target");
    await insertPublicClient(runtime, { clientId: "unlinked", linkResource: false });
    const unlinked = await errorPage({ clientId: "unlinked" });
    expect(`${unlinked.origin}${unlinked.pathname}`).toBe(REDIRECT_URI);
    expect(unlinked.searchParams.get("error")).toBe("invalid_target");
  });

  test("8.2 prompt=none without a session answers login_required to the client", async () => {
    const { location, prepared } = await signInPage(browser(runtime), { prompt: "none" });
    expect(`${location.origin}${location.pathname}`).toBe(REDIRECT_URI);
    expect(location.searchParams.get("error")).toBe("login_required");
    expect(location.searchParams.get("state")).toBe(prepared.state);
  });

  test("SEC-13 an altered or expired signed query is refused with invalid_signature", async () => {
    const client = browser(runtime);
    const { location } = await signInPage(client);
    const query = location.search.slice(1);
    const altered = query.replace("ntscout%3Aaccess", "ntscout%3Aaccesz");
    const tampered = await client.post<{ code?: string; error?: string }>("/api/auth/sign-in/email", {
      email: fixture.alice.email,
      password: fixture.alice.password,
      oauth_query: altered,
    });
    expect(tampered.status).toBe(400);
    expect(JSON.stringify(tampered.body)).toContain("invalid_signature");
    later(10 * MINUTE + SECOND);
    const expired = await client.post("/api/auth/sign-in/email", {
      email: fixture.alice.email,
      password: fixture.alice.password,
      oauth_query: query,
    });
    expect(expired.status).toBe(400);
    expect(JSON.stringify(expired.body)).toContain("invalid_signature");
  });

  test("SEC-21 a user who stays 6 min on /sign-in still resumes the authorization", async () => {
    const client = browser(runtime);
    const { location } = await signInPage(client);
    later(6 * MINUTE);
    const response = await client.post("/api/auth/sign-in/email", {
      email: fixture.alice.email,
      password: fixture.alice.password,
      oauth_query: location.search.slice(1),
    });
    expect(response.status).toBe(200);
    expect(nextLocation(response).pathname).toBe("/select-organization");
  });

  test("8.2 consent refused: access_denied with state", async () => {
    const client = browser(runtime);
    const prepared = await signInPage(client);
    const page = nextLocation(
      await client.post("/api/auth/sign-in/email", {
        email: fixture.alice.email,
        password: fixture.alice.password,
        oauth_query: prepared.location.search.slice(1),
      })
    );
    const selected = await client.post<{ redirectTo: string }>("/api/v1/oauth/organization-selection", {
      oauthQuery: page.search.slice(1),
      organizationId: fixture.acme.id,
    });
    const consent = new URL(selected.body.redirectTo, TEST_ORIGIN);
    const refused = nextLocation(
      await client.post("/api/auth/oauth2/consent", { accept: false, oauth_query: consent.search.slice(1) })
    );
    expect(refused.searchParams.get("error")).toBe("access_denied");
    expect(refused.searchParams.get("state")).toBe(prepared.prepared.state);
  });
});

async function codeFlow() {
  return runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
}

describe("8.2 token endpoint", () => {
  test("SEC-21 wrong verifier, code of another client: invalid_grant", async () => {
    const flow = await codeFlow();
    const wrong = await exchangeCode(backend(runtime), flow, { code_verifier: "x".repeat(64) });
    expect(wrong.body.error).toBe("invalid_grant");
    await insertPublicClient(runtime, { clientId: "other" });
    const other = await exchangeCode(backend(runtime), flow, { client_id: "other" });
    expect(other.body.error).toBe("invalid_grant");
  });

  test("SEC-21 replayed code: invalid_grant and the tokens it issued are revoked", async () => {
    const flow = await codeFlow();
    const first = await exchangeCode(backend(runtime), flow);
    expect(first.status).toBe(200);
    const replay = await exchangeCode(backend(runtime), flow);
    expect(replay.body.error).toBe("invalid_grant");
    expect((await refresh(backend(runtime), first.body.refresh_token)).body.error).toBe("invalid_grant");
    expect(await verifyCode(first.body.access_token)).toBe("INVALID_TOKEN");
  });

  test("SEC-21 code expired after 5 min 1 s", async () => {
    const flow = await codeFlow();
    later(5 * MINUTE + SECOND);
    const response = await exchangeCode(backend(runtime), flow);
    expect(response.body.error).toBe("invalid_grant");
  });

  test("SEC-21 refresh expired after 30 days, access token expired after 15 min", async () => {
    const flow = await codeFlow();
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    later(15 * MINUTE + SECOND);
    expect(await verifyCode(tokens.access_token)).toBe("INVALID_TOKEN");
    later(30 * DAY);
    expect((await refresh(backend(runtime), tokens.refresh_token)).body.error).toBe("invalid_grant");
  });

  test("SEC-21 scope escalation at refresh and resource of another audience are refused", async () => {
    const flow = await runAuthorization(browser(runtime), fixture.alice, {
      select: fixture.acme.id,
      scope: "openid offline_access ntscout:access",
    });
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    const escalated = await refresh(backend(runtime), tokens.refresh_token, {
      scope: "openid offline_access ntscout:access email",
    });
    expect(escalated.body.error).toBe("invalid_scope");
    const foreign = await refresh(backend(runtime), tokens.refresh_token, { resource: "urn:neotamia:service:other" });
    expect(foreign.status).toBe(400);
    expect(decodeJwt((await refresh(backend(runtime), tokens.refresh_token)).body.access_token).payload.scope).toBe(
      "openid offline_access ntscout:access"
    );
  });

  test("SEC-34 a disabled client cannot exchange a code nor refresh", async () => {
    const flow = await codeFlow();
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    const pending = await codeFlow();
    await runtime.connection.db
      .update(schema.oauthClient)
      .set({ disabled: true })
      .where(eq(schema.oauthClient.clientId, "ntscout"));
    expect((await exchangeCode(backend(runtime), pending)).status).toBeGreaterThanOrEqual(400);
    expect((await refresh(backend(runtime), tokens.refresh_token)).status).toBeGreaterThanOrEqual(400);
  });

  test("SEC-21 client_credentials and JSON bodies are refused", async () => {
    const credentials = await formPost<{ error?: string }>(backend(runtime), "/api/auth/oauth2/token", {
      grant_type: "client_credentials",
      client_id: "ntscout",
    });
    expect(credentials.status).toBe(400);
    expect(credentials.body.error).toBeTruthy();
    const json = await backend(runtime).post("/api/auth/oauth2/token", { grant_type: "authorization_code" });
    expect(json.status).toBe(415);
  });

  test("SEC-21 clients and tokens are stored hashed", async () => {
    const flow = await codeFlow();
    const tokens = (await exchangeCode(backend(runtime), flow)).body;
    const rows = await runtime.connection.db.select().from(schema.oauthRefreshToken);
    const dump = JSON.stringify(rows);
    expect(dump.includes(tokens.refresh_token.slice("ntauth_refresh_".length))).toBe(false);
    const codes = JSON.stringify(await runtime.connection.db.select().from(schema.verification));
    expect(codes.includes(flow.code)).toBe(false);
  });
});
