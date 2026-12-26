// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: ordering is what these tests check.
import { describe, expect, test } from "bun:test";
import { fixtures } from "@neotamia/ntauth-test-utils";
import { EnvError, loadApiEnv } from "@/env";

const base = {
  DATABASE_URL: "postgres://u:p@127.0.0.1:5432/ntauth",
  REDIS_URL: "redis://127.0.0.1:6379",
  AUTH_BASE_URL: "https://auth.example.test/api/auth",
  BETTER_AUTH_SECRETS: fixtures.keyEntry(1),
  DATA_ENCRYPTION_KEYS: fixtures.keyEntry("v1"),
};

async function failure(source: Record<string, string | undefined>): Promise<string> {
  try {
    await loadApiEnv(source);
  } catch (error) {
    expect(error).toBeInstanceOf(EnvError);
    return (error as Error).message;
  }
  throw new Error("expected loadApiEnv to fail");
}

describe("API environment (spec 2.5)", () => {
  test("derives the public origin and the default trusted origin from AUTH_BASE_URL", async () => {
    const env = await loadApiEnv(base);
    expect(env.publicOrigin).toBe("https://auth.example.test");
    expect(env.trustedOrigins).toEqual(["https://auth.example.test"]);
    expect(env.oauthCorsOrigins).toEqual([]);
    expect(env.openApiEnabled).toBe(true);
  });

  test("SEC-01 AUTH_BASE_URL must be exactly <origin>/api/auth, https in production", async () => {
    for (const value of [
      "https://auth.example.test",
      "https://auth.example.test/api/auth/",
      "https://auth.example.test/auth",
    ]) {
      expect(await failure({ ...base, AUTH_BASE_URL: value })).toContain("AUTH_BASE_URL");
    }
    expect(
      await failure({ ...base, NODE_ENV: "production", AUTH_BASE_URL: "http://auth.example.test/api/auth" })
    ).toContain("https");
    expect((await loadApiEnv({ ...base, NODE_ENV: "production" })).openApiEnabled).toBe(false);
  });

  test("SEC-15 BETTER_AUTH_SECRET alone is refused, BETTER_AUTH_SECRETS is versioned", async () => {
    const { BETTER_AUTH_SECRETS: _, ...withoutSecrets } = base;
    expect(await failure({ ...withoutSecrets, BETTER_AUTH_SECRET: "x".repeat(40) })).toContain("BETTER_AUTH_SECRET");
    expect(await failure({ ...base, BETTER_AUTH_SECRET: "x".repeat(40) })).toContain("not supported");
    expect(await failure({ ...base, BETTER_AUTH_SECRETS: "plain-secret" })).toContain("<version>:<secret>");
    expect(await failure({ ...base, BETTER_AUTH_SECRETS: "1:c2hvcnQ=" })).toContain("32");
    const secret = fixtures.keyEntry(2).slice(2);
    expect(await failure({ ...base, BETTER_AUTH_SECRETS: `2:${secret},2:${secret}` })).toContain("twice");
    const env = await loadApiEnv({ ...base, BETTER_AUTH_SECRETS: `2:${secret},${fixtures.keyEntry(1)}` });
    expect(env.betterAuthSecrets.map(entry => entry.version)).toEqual([2, 1]);
  });

  test("error messages never echo secret values", async () => {
    const secret = "v1:" + Buffer.alloc(8, 7).toString("base64");
    const message = await failure({ ...base, DATA_ENCRYPTION_KEYS: secret });
    expect(message).not.toContain(secret.slice(3));
  });

  test("rate-limit overrides and proxies are parsed", async () => {
    const env = await loadApiEnv({
      ...base,
      RATE_LIMIT_OAUTH_TOKEN_SUBJECT: "10/60",
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8,::1",
    });
    expect(env.rateLimit.overrides).toEqual({ oauth_token_subject: { limit: 10, windowSeconds: 60 } });
    expect(env.trustedProxies).toHaveLength(2);
    expect(await failure({ ...base, RATE_LIMIT_X: "ten" })).toContain("RATE_LIMIT_X");
  });
});
