import { defineConfig, devices } from "@playwright/test";

// Browser tests of lot L6 against the in-memory API adapter (tests/support/fake-api.ts), on ports
// that do not collide with the root E2E run (58100/58180): web 58200, fake API 58280. The web app
// runs as a production build so the CSP and security headers are the shipped ones (SEC-30).
// At integration (spec 6.4) the same specs move to the real API of the root playwright.config.ts.
const webPort = Number(process.env.L6_WEB_PORT ?? 58200);
const apiPort = Number(process.env.L6_API_PORT ?? 58280);
const webBaseURL = `http://127.0.0.1:${webPort}`;
const apiBaseURL = `http://127.0.0.1:${apiPort}`;

export default defineConfig({
  expect: { timeout: 10_000 },
  forbidOnly: Boolean(process.env.CI),
  fullyParallel: false,
  outputDir: "../../test-results/web-browser",
  reporter: process.env.CI
    ? [["github"], ["html", { open: "never", outputFolder: "../../test-results/web-browser-report" }]]
    : "list",
  retries: process.env.CI ? 1 : 0,
  testDir: "./tests/browser",
  testMatch: "**/*.spec.ts",
  timeout: 45_000,
  use: {
    baseURL: webBaseURL,
    locale: "fr-FR",
    timezoneId: "Europe/Paris",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: "bun tests/support/fake-server.ts",
      env: { ...process.env, FAKE_API_PORT: String(apiPort) },
      reuseExistingServer: false,
      timeout: 30_000,
      url: `${apiBaseURL}/ready`,
    },
    {
      command: `bun --bun nuxt build && bun .output/server/index.mjs`,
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
      timeout: 180_000,
      url: `${webBaseURL}/signed-out`,
    },
  ],
  workers: 1,
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
});
