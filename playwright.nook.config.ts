import { defineConfig, devices } from "@playwright/test";

// The end-to-end suite of apps/web/tests/e2e against the development stack run by Nook over HTTPS
// on the real local domains (no server is started here):
//   1. `bun --env-file=.env --env-file=<e2e env> apps/api/tests/support/e2e-seed.ts` with
//      E2E_SEED_TARGET=development and E2E_RP_ORIGIN=https://ntscout.ntauth.localhost, before the API;
//   2. `bun run dev` (web, api, worker), then the test RP and resource server through `nook run`
//      (docs/v2/integration.md);
//   3. `bun --env-file=<e2e env> playwright test -c playwright.nook.config.ts`.
// The e2e env file (outside the repository) holds E2E_USER_EMAIL, E2E_USER_PASSWORD and
// E2E_ADMIN_TOTP_SECRET, the values the seed used.
const webBaseURL = process.env.E2E_WEB_ORIGIN ?? "https://web.ntauth.localhost";
process.env.E2E_RP_ORIGIN ??= "https://ntscout.ntauth.localhost";
process.env.E2E_ISSUER ??= `${webBaseURL}/api/auth`;
// `bun run dev` serves Nuxt in development mode: the nonce CSP of SEC-30 is checked on the production
// build by the root configuration.
process.env.E2E_WEB_DEV ??= "1";

for (const name of ["E2E_USER_EMAIL", "E2E_USER_PASSWORD", "E2E_ADMIN_TOTP_SECRET"]) {
  if (!process.env[name]) throw new Error(`${name} is required (the values given to the seed)`);
}

export default defineConfig({
  expect: { timeout: 10_000 },
  fullyParallel: false,
  outputDir: "./test-results/playwright-nook",
  reporter: "list",
  retries: 0,
  testDir: "./apps/web/tests/e2e",
  testMatch: "**/*.e2e.ts",
  timeout: 60_000,
  use: {
    baseURL: webBaseURL,
    locale: "fr-FR",
    timezoneId: "Europe/Paris",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  workers: 1,
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
});
