// NTAUTH-140 (T15): disabling an OAuth client sets `oauth_client.tokens_valid_after`; the verifier
// refuses every access token whose `iat` is earlier, so re-enabling the client revives none of them,
// even while their session lives. Resource servers see it once their policy cache entry expires:
// `@neotamia/elysia-auth` caches effective policies `policyCacheTtlMs` (5 s by default, 30 s at most).
//
// The clock is moved with `setSystemTime`: Better Auth signs `iat`, the API compares it and the
// package expires its cache entries with the same `Date`.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, setSystemTime, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { NTSCOUT_AUDIENCE, NTSCOUT_SERVICE } from "@neotamia/permissions";
import { eq } from "drizzle-orm";
import type { Runtime } from "@/runtime";
import { oauthBindingOf } from "@/auth/oauth";
import {
  DEFAULT_POLICY_CACHE_TTL_MS,
  MAX_POLICY_CACHE_TTL_MS,
  NTAuthConfigurationError,
  type NTAuthFetch,
  type NTAuthOptions,
} from "../../../../../packages/elysia-auth/src/index";
import { createResourceServer } from "../../../../../tooling/e2e/resource-server/app";
import { TEST_ORIGIN } from "../../support/env";
import {
  backend,
  browser,
  createOAuthRuntime,
  elevatedAdmin,
  exchangeCode,
  prepareOAuthWorld,
  runAuthorization,
  type OAuthFixture,
} from "./support";

let runtime: Runtime;
let fixture: OAuthFixture;
let admin: Awaited<ReturnType<typeof elevatedAdmin>>;
// Every call the package makes reaches the API in process, at the public origin.
const fetchApi: NTAuthFetch = async (input, init) => runtime.app.handle(new Request(input, init));
const options = (ttl?: number): NTAuthOptions => ({
  baseUrl: TEST_ORIGIN,
  audience: NTSCOUT_AUDIENCE,
  service: NTSCOUT_SERVICE,
  fetch: fetchApi,
  ...(ttl === undefined ? {} : { policyCacheTtlMs: ttl }),
});
/** Half past a whole second, after the tokens of `beforeEach`: their `iat` is strictly earlier. */
let t0: number;

beforeAll(async () => {
  runtime = await createOAuthRuntime();
});
afterAll(async () => {
  setSystemTime();
  await runtime.close();
});
beforeEach(async () => {
  setSystemTime();
  fixture = await prepareOAuthWorld(runtime);
  admin = await elevatedAdmin(runtime, fixture.admin);
});
afterEach(() => {
  setSystemTime();
});

async function accessToken(): Promise<string> {
  const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
  const tokens = await exchangeCode(backend(runtime), flow);
  expect(tokens.status).toBe(200);
  return tokens.body.access_token;
}

/** Freezes the clock at `t0` (see above), after every token issued so far. */
function freezeAfterIssuedTokens(): void {
  t0 = Math.ceil(Date.now() / 1000) * 1000 + 500;
  setSystemTime(new Date(t0));
}

async function disableThenEnable(): Promise<void> {
  expect((await admin.patch("/api/v1/oauth-clients/ntscout", { disabled: true })).status).toBe(200);
  expect((await admin.patch("/api/v1/oauth-clients/ntscout", { disabled: false })).status).toBe(200);
}

/** Lets Alice read NTScout reports in Acme, as the resource server's route requires. */
async function allowReportRead(): Promise<void> {
  for (const [kind, identifier] of [
    ["action", "ntscout:report:read"],
    ["resource", "ntscout:report:*"],
  ] as const) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- the resource entry follows the action.
    expect((await admin.post("/api/v1/services/ntscout/catalog", { kind, identifier })).status).toBe(201);
  }
  const policy = await admin.post<{ id: string }>(`/api/v1/organizations/${fixture.acme.id}/policies`, {
    service: NTSCOUT_SERVICE,
    name: "Lecture des rapports",
    document: {
      version: "2026-01-01",
      statements: [{ sid: "Read", effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] }],
    },
  });
  expect(policy.status).toBe(201);
  const attached = await admin.post(`/api/v1/policies/${policy.body.id}/attachments`, {
    principal: { type: "user", userId: fixture.alice.id },
  });
  expect(attached.status).toBe(201);
}

const policies = async (token: string) =>
  (
    await backend(runtime).get(`/api/v1/iam/effective-policies?organization_id=${fixture.acme.id}&service=ntscout`, {
      headers: { authorization: `Bearer ${token}` },
    })
  ).status;

const userinfo = async (token: string) =>
  (await backend(runtime).get("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${token}` } })).status;

describe("NTAUTH-140 access tokens issued before a client was disabled", () => {
  test("SEC-34 NTAUTH-140 re-enabling a client revives no access token issued before it was disabled", async () => {
    const token = await accessToken();
    expect(await policies(token)).toBe(200);
    expect(await userinfo(token)).toBe(200);
    freezeAfterIssuedTokens();

    await disableThenEnable();
    const [row] = await runtime.connection.db
      .select({ tokensValidAfter: schema.oauthClient.tokensValidAfter })
      .from(schema.oauthClient)
      .where(eq(schema.oauthClient.clientId, "ntscout"));
    expect(row?.tokensValidAfter?.getTime()).toBe(t0);
    // The session still lives: only the issue time refuses the token.
    expect(
      (await runtime.connection.db.select().from(schema.session).where(eq(schema.session.userId, fixture.alice.id)))
        .length
    ).toBeGreaterThan(0);
    expect(await policies(token)).toBe(401);
    expect(await userinfo(token)).toBe(401);
    const verifier = oauthBindingOf(runtime.auth)?.runtime.verifier;
    expect(
      await verifier?.verify(token).then(
        () => "ok",
        () => "refused"
      )
    ).toBe("refused");

    // A token issued after the re-enabling, in a later second, is accepted.
    setSystemTime(new Date(t0 + 1_500));
    const fresh = await accessToken();
    expect(await policies(fresh)).toBe(200);
    expect(await userinfo(fresh)).toBe(200);
  });

  test("SEC-19 NTAUTH-140 a resource server refuses it once its policy cache entry expires: 5 s by default, 30 s at most", async () => {
    await allowReportRead();
    const token = await accessToken();
    expect(DEFAULT_POLICY_CACHE_TTL_MS).toBe(5_000);
    expect(MAX_POLICY_CACHE_TTL_MS).toBe(30_000);
    expect(() => createResourceServer(options(MAX_POLICY_CACHE_TTL_MS + 1))).toThrow(NTAuthConfigurationError);
    const servers = [
      { ttl: DEFAULT_POLICY_CACHE_TTL_MS, server: createResourceServer(options()) },
      { ttl: MAX_POLICY_CACHE_TTL_MS, server: createResourceServer(options(MAX_POLICY_CACHE_TTL_MS)) },
    ];
    const read = (server: (typeof servers)[number]["server"]) =>
      server
        .handle(new Request("http://ntscout.test/reports/42", { headers: { authorization: `Bearer ${token}` } }))
        .then(response => response.status);

    // Both caches are filled at t0, then the client is disabled and enabled again.
    freezeAfterIssuedTokens();
    for (const { server } of servers) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- the order of the calls is what this checks.
      expect(await read(server)).toBe(200);
    }
    await disableThenEnable();
    expect(await policies(token)).toBe(401);

    for (const { ttl, server } of servers) {
      // Within the TTL the cached policies still serve the token: the documented maximum delay.
      setSystemTime(new Date(t0 + ttl - 100));
      // oxlint-disable-next-line eslint/no-await-in-loop -- the order of the calls is what this checks.
      expect({ ttl, status: await read(server) }).toEqual({ ttl, status: 200 });
      setSystemTime(new Date(t0 + ttl + 100));
      // oxlint-disable-next-line eslint/no-await-in-loop -- the order of the calls is what this checks.
      expect({ ttl, status: await read(server) }).toEqual({ ttl, status: 401 });
    }
  });
});
