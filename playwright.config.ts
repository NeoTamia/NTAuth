import { defineConfig, devices } from "@playwright/test";
import { randomBytes } from "node:crypto";

// End-to-end suite against the real stack (spec 6.4, SEC-08): the API on the test database and
// Redis, the production build of the web app, the test resource server of lot L5 and the NTScout
// test relying party (HTTPS, tooling/e2e/ntscout-rp). The browser only talks to the web origin,
// which proxies /api/** to the API (spec 2.6), so the issuer is the web origin. Dedicated ports:
// 8080 and 3100 are often taken locally. `E2E_PORT_OFFSET` shifts them all, so that runs from
// several worktrees do not collide.
const portOffset = Number(process.env.E2E_PORT_OFFSET ?? 0);
const apiPort = 58180 + portOffset;
const webPort = 58100 + portOffset;
const resourcePort = 58190 + portOffset;
const rpPort = 58143 + portOffset;
const workerPort = 58181 + portOffset;
const apiBaseURL = `http://127.0.0.1:${apiPort}`;
const webBaseURL = `http://127.0.0.1:${webPort}`;
const issuer = `${webBaseURL}/api/auth`;
// `*.localhost` resolves to loopback in Chromium; Better Auth refuses exact loopback hosts for web clients.
const rpOrigin = `https://ntscout-rp.localhost:${rpPort}`;
const databaseURL = process.env.TEST_DATABASE_URL;
const redisURL = process.env.TEST_REDIS_URL;

if (!databaseURL || !redisURL) throw new Error("TEST_DATABASE_URL and TEST_REDIS_URL are required for browser tests");

// Secrets, the seeded password and the admin TOTP secret are generated per run and never written to disk.
const key = () => randomBytes(32).toString("base64");
const base32 = (bytes: Buffer) => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0");
  return (bits.match(/.{1,5}/g) ?? []).map(chunk => alphabet[Number.parseInt(chunk.padEnd(5, "0"), 2)]).join("");
};
process.env.E2E_BETTER_AUTH_SECRETS ??= `1:${key()}`;
process.env.E2E_DATA_ENCRYPTION_KEYS ??= `v1:${key()}`;
process.env.E2E_USER_EMAIL ??= "alice.e2e@example.test";
process.env.E2E_USER_PASSWORD ??= `Pw-${randomBytes(15).toString("base64url")}`;
process.env.E2E_ADMIN_TOTP_SECRET ??= base32(randomBytes(20));
process.env.E2E_RP_ORIGIN = rpOrigin;
process.env.E2E_ISSUER = issuer;

export default defineConfig({
  expect: { timeout: 10_000 },
  forbidOnly: Boolean(process.env.CI),
  fullyParallel: false,
  outputDir: "./test-results/playwright",
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
  retries: process.env.CI ? 1 : 0,
  testDir: "./apps/web/tests/e2e",
  testMatch: "**/*.e2e.ts",
  timeout: 60_000,
  use: {
    baseURL: webBaseURL,
    locale: "fr-FR",
    timezoneId: "Europe/Paris",
    // The test RP serves a throwaway self-signed certificate.
    ignoreHTTPSErrors: true,
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    video: "retain-on-failure",
  },
  webServer: [
    {
      // Playwright starts web servers before any global setup: the seed (migrations, reset, users,
      // NTScout) runs first in the same command, so the API never boots on another run's data.
      command: "bun apps/api/tests/support/e2e-seed.ts && bun apps/api/src/index.ts",
      env: {
        ...process.env,
        API_HOST: "127.0.0.1",
        API_PORT: String(apiPort),
        AUTH_BASE_URL: issuer,
        TRUSTED_ORIGINS: webBaseURL,
        TRUSTED_PROXY_CIDRS: "127.0.0.1/32,::1/128",
        DATABASE_URL: databaseURL,
        REDIS_URL: redisURL,
        BETTER_AUTH_SECRETS: process.env.E2E_BETTER_AUTH_SECRETS,
        DATA_ENCRYPTION_KEYS: process.env.E2E_DATA_ENCRYPTION_KEYS,
        // Every test signs users in from the same loopback address; the limits have their own suite.
        RATE_LIMIT_ENABLED: "false",
        NODE_ENV: "test",
      },
      reuseExistingServer: false,
      // E2E_SERVER_LOGS=1 prints the API's JSON logs (never DEBUG: it turns on Nuxt's timing build).
      stdout: process.env.E2E_SERVER_LOGS ? "pipe" : "ignore",
      timeout: 90_000,
      url: `${apiBaseURL}/ready`,
    },
    {
      // The production build: the CSP and security headers under test are the shipped ones (SEC-30).
      command: "cd apps/web && bun --bun nuxt build && bun .output/server/index.mjs",
      env: {
        ...process.env,
        HOST: "127.0.0.1",
        PORT: String(webPort),
        NITRO_HOST: "127.0.0.1",
        NITRO_PORT: String(webPort),
        NUXT_API_BASE_URL: apiBaseURL,
        NUXT_PUBLIC_ORIGIN: webBaseURL,
      },
      reuseExistingServer: false,
      timeout: 240_000,
      url: `${webBaseURL}/signed-out`,
    },
    {
      // The real outbox: invitation and reset emails go to the shared Mailpit (127.0.0.1:1025).
      command: "bun apps/worker/src/index.ts",
      env: {
        ...process.env,
        NODE_ENV: "test",
        WORKER_HOST: "127.0.0.1",
        WORKER_PORT: String(workerPort),
        DATABASE_URL: databaseURL,
        DATA_ENCRYPTION_KEYS: process.env.E2E_DATA_ENCRYPTION_KEYS,
        SMTP_HOST: process.env.E2E_SMTP_HOST ?? "127.0.0.1",
        SMTP_PORT: process.env.E2E_SMTP_PORT ?? "1025",
        SMTP_SECURE: "false",
        // Mailpit (shared locally, the CI service in the E2E job) only speaks plain SMTP.
        SMTP_ALLOW_INSECURE: "true",
        SMTP_FROM: "NTAuth E2E <no-reply@e2e.test>",
        OUTBOX_POLL_INTERVAL_MS: "200",
      },
      reuseExistingServer: false,
      timeout: 120_000,
      url: `http://127.0.0.1:${workerPort}/ready`,
    },
    {
      // Lot L5's resource server: `@neotamia/elysia-auth` against the web origin (JWKS and policies).
      command: "bun tooling/e2e/resource-server/server.ts",
      env: { ...process.env, NTAUTH_BASE_URL: webBaseURL, RESOURCE_SERVER_PORT: String(resourcePort) },
      reuseExistingServer: false,
      timeout: 30_000,
      url: `http://127.0.0.1:${resourcePort}/reports/0`,
    },
    {
      command: "bun tooling/e2e/ntscout-rp/server.ts",
      env: {
        ...process.env,
        NTAUTH_ISSUER: issuer,
        RESOURCE_SERVER: `http://127.0.0.1:${resourcePort}`,
        RP_PORT: String(rpPort),
      },
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
      timeout: 30_000,
      url: `https://127.0.0.1:${rpPort}/`,
    },
  ],
  workers: 1,
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
});
