import { expect, test, type Page } from "@playwright/test";

const email = process.env.E2E_USER_EMAIL ?? "";
const password = process.env.E2E_USER_PASSWORD ?? "";

async function open(page: Page, path: string): Promise<void> {
  await page.goto(path);
  await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
}

test("S8 sign-in against Better Auth core, then sign-out", async ({ page }) => {
  await open(page, "/account");
  await expect(page).toHaveURL(/\/sign-in\?redirect=(%2F|\/)account$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Mot de passe").fill(password);
  await page.getByRole("button", { name: "Se connecter" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByTestId("account-name")).toHaveText("Alice E2E");
  // Sign-out sits in the account menu once GET /api/v1/me answers (lot L1), in the header before.
  const menu = page.getByTestId("account-menu");
  if (await menu.isVisible()) {
    await menu.click();
    await page.getByRole("menuitem", { name: "Se déconnecter" }).click();
  } else {
    await page.getByRole("button", { name: "Se déconnecter" }).click();
  }
  await expect(page).toHaveURL(/\/signed-out$/);
  await page.goto("/account");
  await expect(page).toHaveURL(/\/sign-in/);
});

test("S8 a wrong password shows one non-enumerating message", async ({ page }) => {
  await open(page, "/sign-in");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Mot de passe").fill("not-the-right-password");
  await page.getByRole("button", { name: "Se connecter" }).click();
  await expect(page.getByRole("alert")).toHaveText("Email ou mot de passe incorrect.");
});

test("S8 an external redirect parameter is never followed", async ({ page }, testInfo) => {
  await open(page, "/sign-in?redirect=//evil.example.test");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Mot de passe").fill(password);
  await page.getByRole("button", { name: "Se connecter" }).click();
  await expect(page).toHaveURL(`${testInfo.project.use.baseURL}/account`);
});
