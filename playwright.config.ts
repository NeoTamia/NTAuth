import { defineConfig, devices } from "@playwright/test";
import { randomBytes } from "node:crypto";

// Dedicated ports: 8080 and 3100 are often taken locally. The browser only talks to the web origin,
// which proxies /api/** to the API (spec 2.6), so the issuer is the web origin.
const apiPort = 58180;
const webPort = 58100;
const apiBaseURL = `http://127.0.0.1:${apiPort}`;
const webBaseURL = `http://127.0.0.1:${webPort}`;
const databaseURL = process.env.TEST_DATABASE_URL;
const redisURL = process.env.TEST_REDIS_URL;

if (!databaseURL || !redisURL) throw new Error("TEST_DATABASE_URL and TEST_REDIS_URL are required for browser tests");

// Secrets and the seeded password are generated per run and never written to disk.
const key = () => randomBytes(32).toString("base64");
process.env.E2E_BETTER_AUTH_SECRETS ??= `1:${key()}`;
process.env.E2E_DATA_ENCRYPTION_KEYS ??= `v1:${key()}`;
process.env.E2E_USER_EMAIL ??= "alice.e2e@example.test";
process.env.E2E_USER_PASSWORD ??= `Pw-${randomBytes(15).toString("base64url")}`;

export default defineConfig({
  expect: { timeout: 10_000 },
  forbidOnly: Boolean(process.env.CI),
  fullyParallel: false,
  outputDir: "./test-results/playwright",
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
  retries: process.env.CI ? 1 : 0,
  testDir: "./apps/web/tests/e2e",
  testMatch: "**/*.e2e.ts",
  timeout: 45_000,
  use: {
    baseURL: webBaseURL,
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    video: "retain-on-failure",
  },
  webServer: [
    {
      // Playwright starts web servers before any global setup: the seed (migrations, reset, user)
      // runs first in the same command, so the API never boots on another run's data.
      command: "bun apps/api/tests/support/e2e-seed.ts && bun apps/api/src/index.ts",
      env: {
        ...process.env,
        API_HOST: "127.0.0.1",
        API_PORT: String(apiPort),
        AUTH_BASE_URL: `${webBaseURL}/api/auth`,
        TRUSTED_ORIGINS: webBaseURL,
        TRUSTED_PROXY_CIDRS: "127.0.0.1/32,::1/128",
        DATABASE_URL: databaseURL,
        REDIS_URL: redisURL,
        BETTER_AUTH_SECRETS: process.env.E2E_BETTER_AUTH_SECRETS,
        DATA_ENCRYPTION_KEYS: process.env.E2E_DATA_ENCRYPTION_KEYS,
        NODE_ENV: "test",
      },
      reuseExistingServer: false,
      timeout: 60_000,
      url: `${apiBaseURL}/ready`,
    },
    {
      // Nuxt directly, not the `dev` script: nook-run would move it to its own route and port.
      command: `cd apps/web && bun --bun nuxt dev --host 127.0.0.1 --port ${webPort}`,
      env: {
        ...process.env,
        NODE_ENV: "test",
        NUXT_API_BASE_URL: apiBaseURL,
        NUXT_PUBLIC_ORIGIN: webBaseURL,
      },
      reuseExistingServer: false,
      timeout: 90_000,
      url: `${webBaseURL}/signed-out`,
    },
  ],
  workers: 1,
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
});
