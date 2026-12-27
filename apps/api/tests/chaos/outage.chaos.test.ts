// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
// SEC-28 with real outages: the containers of the dedicated Compose project are stopped, restarted
// and started again while one API runtime keeps serving (`bun run test:chaos`, tooling/chaos/run.ts).
// Never run against a shared stack: the suite refuses to start without CHAOS_COMPOSE_PROJECT.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createTestAccessTokens } from "../support/access-token";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime, signIn } from "../support/runtime";
import { createIamWorld, effectiveWithToken, type IamWorld } from "../integration/iam/world";
import {
  backend,
  browser as oauthBrowser,
  createOAuthRuntime,
  exchangeCode,
  prepareOAuthWorld,
  runAuthorization,
} from "../integration/oauth/support";
import type { Runtime } from "@/runtime";

const project = process.env.CHAOS_COMPOSE_PROJECT;
if (!project) throw new Error("Run the chaos suite through `bun run test:chaos` (CHAOS_COMPOSE_PROJECT)");

function docker(...args: string[]): void {
  const result = Bun.spawnSync(["docker", ...args], { stdout: "ignore", stderr: "pipe" });
  if (result.exitCode !== 0) throw new Error(`docker ${args.join(" ")} failed: ${result.stderr.toString()}`);
}

const container = (service: "postgres" | "redis") => `${project}-${service}-1`;

async function until(check: () => Promise<boolean>, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check().catch(() => false)) return;
    await Bun.sleep(250);
  }
  throw new Error("condition not reached in time");
}

let runtime: Runtime;
let tokens: Awaited<ReturnType<typeof createTestAccessTokens>>;
let world: IamWorld;

beforeAll(async () => {
  tokens = await createTestAccessTokens("https://auth.example.test/api/auth");
  runtime = await createTestRuntime({
    overrides: { accessTokenVerifier: tokens.verifier, peerAddress: () => "198.51.100.200" },
  });
  world = await createIamWorld(runtime, tokens);
  const policy = await world.clients.admin.post<{ id: string }>(`/api/v1/organizations/${world.acme.id}/policies`, {
    service: "ntscout",
    name: "Lecture",
    document: {
      version: "2026-01-01",
      statements: [{ sid: "Read", effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:*"] }],
    },
  });
  await world.clients.admin.post(`/api/v1/policies/${policy.body.id}/attachments`, {
    principal: { type: "user", userId: world.people.alice.id },
  });
  await world.clients.admin.post(`/api/v1/organizations/${world.acme.id}/service-grants`, {
    userId: world.people.alice.id,
    service: "ntscout",
  });
});

afterAll(async () => {
  docker("start", container("redis"));
  docker("start", container("postgres"));
  await runtime?.close();
});

async function ready(): Promise<number> {
  const response = await runtime.app.handle(new Request(`${TEST_ORIGIN}/ready`));
  await response.arrayBuffer();
  return response.status;
}

async function failedSignIn(email: string): Promise<number> {
  const response = await runtime.app.handle(
    new Request(`${TEST_ORIGIN}/api/auth/sign-in/email`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: TEST_ORIGIN },
      body: JSON.stringify({ email, password: "wrong-password-123" }),
    })
  );
  await response.arrayBuffer();
  return response.status;
}

describe("SEC-28 Redis outage and docker restart", () => {
  test("SEC-28 Redis stopped: /ready 503, effective policies from PostgreSQL, failed sign-ins still limited", async () => {
    const aliceToken = await world.tokenFor(world.people.alice.id, world.acme.id);
    const before = await effectiveWithToken(runtime, aliceToken, { organizationId: world.acme.id });
    expect(before.status).toBe(200);
    expect(before.body.statements).toHaveLength(1);

    docker("stop", container("redis"));
    await until(async () => (await ready()) === 503);
    const during = await effectiveWithToken(runtime, aliceToken, { organizationId: world.acme.id });
    expect(during.status).toBe(200);
    expect(during.body.statements).toHaveLength(1);
    expect(during.body.etag).toBe(before.body.etag);

    const statuses: number[] = [];
    for (let index = 0; index < 11; index += 1) statuses.push(await failedSignIn("outage@example.test"));
    expect(statuses.slice(0, 10).every(status => status === 401)).toBe(true);
    expect(statuses[10]).toBe(429);
    expect(runtime.metrics.render()).toContain("ntauth_rate_limit_degraded 1");

    // A change made during the outage is visible at once: nothing is served from a stale cache.
    const grants = (await world.clients.admin.get(`/api/v1/organizations/${world.acme.id}/service-grants`)).body as {
      items: { id: string; user: { userId: string } }[];
    };
    const grant = grants.items.find(item => item.user.userId === world.people.alice.id);
    expect(
      (await world.clients.admin.patch(`/api/v1/service-grants/${grant?.id}`, { status: "inactive" })).status
    ).toBe(200);
    const inactive = await effectiveWithToken(runtime, aliceToken, { organizationId: world.acme.id });
    expect(inactive.body.statements).toEqual([]);
    expect((await world.clients.admin.patch(`/api/v1/service-grants/${grant?.id}`, { status: "active" })).status).toBe(
      200
    );

    docker("start", container("redis"));
    await until(async () => (await ready()) === 200);
  });

  test("SEC-28 docker restart: the first call fails over at once, then Redis serves again without an API restart", async () => {
    await until(async () => (await ready()) === 200);
    expect(await failedSignIn("restart@example.test")).toBe(401);
    expect(((await runtime.redis.send("KEYS", ["ntauth:rl:auth_sign_in:*"])) as string[]).length).toBeGreaterThan(0);

    docker("restart", "--time", "0", container("redis"));
    // Whatever the reconnection state, no request waits on Redis and none is let through unlimited.
    const startedAt = performance.now();
    expect(await failedSignIn("restart@example.test")).toBe(401);
    expect(performance.now() - startedAt).toBeLessThan(2_500);

    await until(async () => (await ready()) === 200);
    // Back on the Redis store: a new subject lands in Redis and the degraded gauge falls to 0.
    await until(async () => {
      await failedSignIn(`after-${crypto.randomUUID()}@example.test`);
      return runtime.metrics.render().includes("ntauth_rate_limit_degraded 0");
    });
    const aliceToken = await world.tokenFor(world.people.alice.id, world.acme.id);
    const after = await effectiveWithToken(runtime, aliceToken, { organizationId: world.acme.id });
    expect(after.status).toBe(200);
    expect(after.body.statements).toHaveLength(1);
  });
});

describe("SEC-28 PostgreSQL outage", () => {
  test("SEC-28 PostgreSQL stopped: /ready 503, the session guard 503 NOT_READY, nothing is granted, and service resumes without an API restart", async () => {
    // The real verifier this time (one SQL query per call, SEC-14) and a token of the real flow.
    const real = await createOAuthRuntime();
    try {
      const fixture = await prepareOAuthWorld(real);
      const flow = await runAuthorization(oauthBrowser(real), fixture.alice, { select: fixture.acme.id });
      const accessToken = (await exchangeCode(backend(real), flow)).body.access_token;
      const policies = () => effectiveWithToken(real, accessToken, { organizationId: fixture.acme.id });
      const browser = await signIn(real, fixture.alice);
      expect((await browser.get("/api/v1/me")).status).toBe(200);
      expect((await policies()).status).toBe(200);
      const readyOf = async () => (await real.app.handle(new Request(`${TEST_ORIGIN}/ready`))).status;

      docker("stop", container("postgres"));
      await until(async () => (await readyOf()) === 503);
      // Refused, never served, and not a sign-in prompt (NTAUTH-134): the session guard cannot read
      // the session, so it answers 503 NOT_READY and the browser keeps its cookie for the retry.
      const me = await browser.get<{ code: string }>("/api/v1/me");
      expect(me.status).toBe(503);
      expect(me.body.code).toBe("NOT_READY");
      expect(me.text).not.toMatch(/postgres|ECONNREFUSED|stack/i);
      const during = await policies();
      expect([401, 500, 503]).toContain(during.status);
      expect(JSON.stringify(during.body ?? null)).not.toMatch(/postgres|ECONNREFUSED|stack/i);

      docker("start", container("postgres"));
      await until(async () => (await readyOf()) === 200, 60_000);
      await until(async () => (await browser.get("/api/v1/me")).status === 200);
      expect((await policies()).status).toBe(200);
    } finally {
      await real.close();
    }
  });
});
