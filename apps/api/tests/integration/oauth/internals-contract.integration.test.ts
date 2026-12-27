// SEC-13: contract of the Better Auth 1.7.32 internals NTAuth relies on. Any format change on an
// upgrade (code value, token hash, signed query, provider state, hook order) fails here first.
// oxlint-disable eslint/no-await-in-loop -- protocol steps run one after another on purpose.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { Glob } from "bun";
import { oauthBindingOf } from "@/auth/oauth";
import {
  authorizationRequestHash,
  readAuthorizationCode,
  readRefreshToken,
  verifySignedAuthorizationRequest,
} from "@/auth/oauth/better-auth-internals";
import type { OAuthHookName } from "@/auth/oauth/context";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../../support/env";
import {
  authorizationUrl,
  backend,
  browser,
  createOAuthRuntime,
  exchangeCode,
  nextLocation,
  prepareOAuthWorld,
  refresh,
  sessionIdOf,
  type FlowResult,
  type OAuthFixture,
} from "./support";

let runtime: Runtime;
let fixture: OAuthFixture;
const journal: { hook: OAuthHookName; detail: Record<string, unknown> }[] = [];

beforeAll(async () => {
  runtime = await createOAuthRuntime();
});
afterAll(async () => {
  await runtime.close();
});
beforeEach(async () => {
  fixture = await prepareOAuthWorld(runtime);
  journal.length = 0;
  oauthBindingOf(runtime.auth)?.observe((hook, detail) => journal.push({ hook, detail }));
});
afterEach(() => {
  oauthBindingOf(runtime.auth)?.observe(undefined);
});

describe("SEC-13 Better Auth internals", () => {
  test("SEC-13 hook journal of a P7 flow and the same request hash on the page and in every hook", async () => {
    const client = browser(runtime);
    const prepared = await authorizationUrl();
    const steps: string[] = [];
    const mark = (step: string) => {
      steps.push(step);
      journal.push({ hook: step as OAuthHookName, detail: { step: true } });
    };

    const login = nextLocation(await client.get(prepared.url));
    mark("sign-in");
    const page = nextLocation(
      await client.post("/api/auth/sign-in/email", {
        email: fixture.alice.email,
        password: fixture.alice.password,
        oauth_query: login.search.slice(1),
      })
    );
    expect(page.pathname).toBe("/select-organization");
    const pageRequest = await verifySignedAuthorizationRequest(runtime.auth, page.search.slice(1));
    expect(pageRequest?.requestHash).toBe(authorizationRequestHash(login.search.slice(1)));

    mark("continue");
    const selected = await client.post<{ redirectTo: string }>("/api/v1/oauth/organization-selection", {
      oauthQuery: page.search.slice(1),
      organizationId: fixture.acme.id,
    });
    const consent = new URL(selected.body.redirectTo, TEST_ORIGIN);
    expect(consent.pathname).toBe("/consent");
    expect(consent.searchParams.get("ba_pl")).toBe(await sessionIdOf(client));

    mark("consent");
    const callback = nextLocation(
      await client.post("/api/auth/oauth2/consent", { accept: true, oauth_query: consent.search.slice(1) })
    );
    const flow: FlowResult = { callback, code: callback.searchParams.get("code") ?? "", prepared, pages: [] };
    mark("token");
    const tokens = await exchangeCode(backend(runtime), flow);
    mark("refresh");
    expect((await refresh(backend(runtime), tokens.body.refresh_token)).status).toBe(200);

    const sequence = journal.map(entry =>
      entry.detail.step
        ? `[${entry.hook}]`
        : `${entry.hook}${entry.hook === "shouldRedirect" ? `(${String(entry.detail.isContinuation)})` : ""}`
    );
    expect(sequence).toEqual([
      "[sign-in]",
      "shouldRedirect(false)",
      "[continue]",
      "shouldRedirect(true)",
      "consentReferenceId",
      "[consent]",
      "consentReferenceId",
      "consentReferenceId",
      "[token]",
      "accessTokenClaims",
      "[refresh]",
      "accessTokenClaims",
    ]);
    const hashes = new Set(journal.filter(entry => entry.detail.requestHash).map(entry => entry.detail.requestHash));
    expect([...hashes]).toEqual([pageRequest?.requestHash]);
    expect(journal.filter(entry => entry.hook === "accessTokenClaims").map(entry => entry.detail.grantType)).toEqual([
      "authorization_code",
      "refresh_token",
    ]);
  });

  test("SEC-13 a real code and a real refresh token are read back: user, organization, client, revocation", async () => {
    const client = browser(runtime);
    const prepared = await authorizationUrl({ organizationId: fixture.acme.id });
    const login = nextLocation(await client.get(prepared.url));
    let next = nextLocation(
      await client.post("/api/auth/sign-in/email", {
        email: fixture.alice.email,
        password: fixture.alice.password,
        oauth_query: login.search.slice(1),
      })
    );
    const selected = await client.post<{ redirectTo: string }>("/api/v1/oauth/organization-selection", {
      oauthQuery: next.search.slice(1),
      organizationId: fixture.acme.id,
    });
    next = new URL(selected.body.redirectTo, TEST_ORIGIN);
    next = nextLocation(
      await client.post("/api/auth/oauth2/consent", { accept: true, oauth_query: next.search.slice(1) })
    );
    const code = next.searchParams.get("code") ?? "";
    const stored = await readAuthorizationCode(runtime.connection.db, code);
    expect(stored).toMatchObject({
      clientId: "ntscout",
      userId: fixture.alice.id,
      sessionId: await sessionIdOf(client),
      organizationId: fixture.acme.id,
    });
    expect(stored?.expiresAt.getTime()).toBeGreaterThan(Date.now() + 4 * 60 * 1000);

    const tokens = await exchangeCode(backend(runtime), { callback: next, code, prepared, pages: [] });
    expect(await readAuthorizationCode(runtime.connection.db, code)).toBeNull();
    const family = await readRefreshToken(runtime.connection.db, tokens.body.refresh_token);
    expect(family).toMatchObject({
      clientId: "ntscout",
      userId: fixture.alice.id,
      organizationId: fixture.acme.id,
      revoked: false,
    });
    expect(family?.authorizationCodeId).toBeTruthy();
    await refresh(backend(runtime), tokens.body.refresh_token);
    expect((await readRefreshToken(runtime.connection.db, tokens.body.refresh_token))?.revoked).toBe(true);
    expect(await readRefreshToken(runtime.connection.db, "ntauth_refresh_unknown")).toBeNull();
  });

  test("SEC-13 a signed query modified by one byte is refused by the verifier and by Better Auth", async () => {
    const client = browser(runtime);
    const prepared = await authorizationUrl();
    const query = nextLocation(await client.get(prepared.url)).search.slice(1);
    expect(await verifySignedAuthorizationRequest(runtime.auth, query)).not.toBeNull();
    const signature = new URLSearchParams(query).get("sig") ?? "";
    const flipped = signature.startsWith("A") ? `B${signature.slice(1)}` : `A${signature.slice(1)}`;
    const altered = query.replace(`sig=${encodeURIComponent(signature)}`, `sig=${encodeURIComponent(flipped)}`);
    expect(altered).not.toBe(query);
    expect(await verifySignedAuthorizationRequest(runtime.auth, altered)).toBeNull();
    const response = await client.post("/api/auth/sign-in/email", {
      email: fixture.alice.email,
      password: fixture.alice.password,
      oauth_query: altered,
    });
    expect(response.status).toBe(400);
  });

  test("SEC-13 static: Better Auth formats are only read in better-auth-internals.ts", async () => {
    const root = `${import.meta.dir}/../../..`;
    const patterns = [
      /schema\.verification\b/,
      /verification\.value/,
      /getOAuthProviderState\(/,
      /verifyOAuthQueryParams\(/,
      /oauthRefreshToken\.token/,
      /schema\.jwks\b/,
      /import \{[^}]*\bcreateJwk\b/,
    ];
    const offenders: string[] = [];
    for await (const file of new Glob("src/**/*.ts").scan({ cwd: root })) {
      if (file.endsWith("better-auth-internals.ts") || file.endsWith("auth/better-auth.ts")) continue;
      const text = await Bun.file(`${root}/${file}`).text();
      for (const pattern of patterns) if (pattern.test(text)) offenders.push(`${file}: ${pattern.source}`);
    }
    expect(offenders).toEqual([]);
  });
});
