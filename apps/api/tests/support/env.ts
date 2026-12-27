import { fixtures } from "@neotamia/ntauth-test-utils";
import { loadApiEnv, type ApiEnv } from "@/env";

export const TEST_ORIGIN = "https://auth.example.test";
export const TEST_ISSUER = `${TEST_ORIGIN}/api/auth`;

/** Validated environment for integration tests: test database, test Redis, generated secrets. */
export async function testApiEnv(overrides: Record<string, string | undefined> = {}): Promise<ApiEnv> {
  const databaseUrl = process.env.TEST_DATABASE_URL;
  const redisUrl = process.env.TEST_REDIS_URL;
  if (!databaseUrl || !redisUrl) throw new Error("TEST_DATABASE_URL and TEST_REDIS_URL are required");
  return loadApiEnv({
    NODE_ENV: "test",
    DATABASE_URL: databaseUrl,
    REDIS_URL: redisUrl,
    AUTH_BASE_URL: TEST_ISSUER,
    BETTER_AUTH_SECRETS: fixtures.keyEntry(1),
    DATA_ENCRYPTION_KEYS: fixtures.keyEntry("v1"),
    TRUSTED_PROXY_CIDRS: "10.0.0.0/8",
    ...overrides,
  });
}
