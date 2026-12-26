// Builds every dependency of the API from a validated environment. Used by index.ts and by the
// integration tests, so both run the same composition.
import { createDatabase, type DatabaseConnection } from "@neotamia/ntauth-database";
import { createLogger, MetricsRegistry, type Logger } from "@neotamia/ntauth-observability";
import { sql } from "drizzle-orm";
import { createApp, type App } from "./app";
import type { RedisClient } from "bun";
import type { AccessTokenVerifier } from "./auth/access-token";
import { createAuth, type Auth } from "./auth/better-auth";
import { createNTAuthAccessTokenVerifier, createOAuthExtension } from "./auth/oauth";
import type { ApiEnv } from "./env";
import { createGuards } from "./http/guards";
import { systemClock, type Clock } from "./http/request-context";
import { createIamInvalidation } from "./iam/cache";
import { createRedis, isRedisReady, keepRedisConnected } from "./redis";
import {
  createRateLimitRules,
  createFallbackRateLimitStore,
  createMemoryRateLimitStore,
  createRateLimiter,
  createRedisRateLimitStore,
  type RateLimitRule,
} from "./security/rate-limit";

export interface RuntimeOverrides {
  clock?: Clock;
  logger?: Logger;
  peerAddress?: (request: Request) => string | undefined;
  rateLimitRules?: readonly RateLimitRule[];
  accessTokenVerifier?: AccessTokenVerifier;
  onQuery?: (query: string) => void;
}

export interface Runtime {
  app: App;
  auth: Auth;
  connection: DatabaseConnection;
  redis: RedisClient;
  logger: Logger;
  metrics: MetricsRegistry;
  close(): Promise<void>;
}

export function createRuntime(env: ApiEnv, overrides: RuntimeOverrides = {}): Runtime {
  const connection: DatabaseConnection = createDatabase(env.databaseUrl, {
    max: env.databasePoolMax,
    ...(overrides.onQuery ? { onQuery: overrides.onQuery } : {}),
  });
  const { db } = connection;
  const redis = createRedis(env.redisUrl);
  const clock = overrides.clock ?? systemClock;
  const logger = overrides.logger ?? createLogger("api");
  const metrics = new MetricsRegistry();
  const stopRedisWatchdog = keepRedisConnected(redis, () => logger.warn("redis.unavailable"));
  const extension = createOAuthExtension();
  const auth: Auth = createAuth({
    db,
    authBaseUrl: env.authBaseUrl,
    secrets: env.betterAuthSecrets,
    trustedOrigins: env.trustedOrigins,
    production: env.nodeEnv === "production",
    extension,
  });
  const store = createFallbackRateLimitStore(
    createRedisRateLimitStore(redis),
    createMemoryRateLimitStore(),
    degraded => {
      logger.warn("rate_limit.degraded", { degraded });
      metrics.set(
        "ntauth_rate_limit_degraded",
        "1 while rate limits run on the in-memory fallback",
        {},
        degraded ? 1 : 0
      );
    }
  );

  const app = createApp({
    db,
    auth,
    guards: createGuards({ auth, db, clock }),
    clock,
    keyring: env.keyring,
    redis,
    logger,
    metrics,
    authBaseUrl: env.authBaseUrl,
    publicOrigin: env.publicOrigin,
    iamInvalidation: createIamInvalidation(redis, { logger }),
    // Lot L4 verifier (SEC-01, SEC-14): keys in memory, issuer fixed to AUTH_BASE_URL, one SQL query.
    accessTokenVerifier:
      overrides.accessTokenVerifier ?? createNTAuthAccessTokenVerifier({ db, issuer: env.authBaseUrl, clock }),
    trustedOrigins: env.trustedOrigins,
    oauthCorsOrigins: env.oauthCorsOrigins,
    trustedProxies: env.trustedProxies,
    rateLimiter: createRateLimiter({
      store,
      rules: overrides.rateLimitRules ?? createRateLimitRules({ secureCookies: env.nodeEnv === "production" }),
      enabled: env.rateLimit.enabled,
      overrides: env.rateLimit.overrides,
    }),
    authPaths: extension.authPaths,
    openApiEnabled: env.openApiEnabled,
    readiness: async () => ({
      database: await db
        .execute(sql`select 1`)
        .then(() => true)
        .catch(() => false),
      redis: await isRedisReady(redis),
    }),
    ...(overrides.peerAddress ? { peerAddress: overrides.peerAddress } : {}),
  });

  return {
    app,
    auth,
    connection,
    redis,
    logger,
    metrics,
    async close(): Promise<void> {
      stopRedisWatchdog();
      redis.close();
      await connection.client.end({ timeout: 5 });
    },
  };
}
