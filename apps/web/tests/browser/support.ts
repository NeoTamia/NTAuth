// Shared helpers of the browser tests: fake API controls, hydration wait, sign-in and the axe audit
// (no serious or critical violation, spec 5.7).
import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";
import { FAKE_PASSWORD, FAKE_TOTP, type Scenario } from "../support/fixtures";

export { FAKE_PASSWORD, FAKE_TOTP };
export const USERS = {
  admin: "camille.martin@neotamia.test",
  alice: "alice@acme.test",
  owner: "olivia.bernard@acme.test",
  orgAdmin: "bob.lefevre@acme.test",
} as const;

const fakeApi = `http://127.0.0.1:${process.env.L6_API_PORT ?? 58280}`;

export async function resetFake(scenario: Scenario = "default"): Promise<void> {
  const response = await fetch(`${fakeApi}/__fake/reset`, { method: "POST", body: JSON.stringify({ scenario }) });
  expect(response.ok).toBe(true);
}

export async function failNext(entry: {
  method: string;
  path: string;
  status: number;
  code?: string;
  retryAfterSeconds?: number;
}) {
  await fetch(`${fakeApi}/__fake/fail`, { method: "POST", body: JSON.stringify(entry) });
}

export async function open(page: Page, path: string): Promise<void> {
  await page.goto(path);
  await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
}

export async function signIn(page: Page, email: string, path = "/sign-in"): Promise<void> {
  await open(page, path);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Mot de passe", { exact: true }).fill(FAKE_PASSWORD);
  await page.getByRole("button", { name: "Se connecter" }).click();
}

export async function expectAccessible(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const blocking = results.violations.filter(
    violation => violation.impact === "serious" || violation.impact === "critical"
  );
  expect(
    blocking.map(violation => `${violation.id}: ${violation.nodes.map(node => node.target.join(" ")).join(", ")}`)
  ).toEqual([]);
}

/** Collects CSP violations reported by the browser (SEC-30). */
export function watchCsp(page: Page): string[] {
  const violations: string[] = [];
  page.on("console", message => {
    if (message.type() === "error" && /Content Security Policy/i.test(message.text())) violations.push(message.text());
  });
  return violations;
}

export async function stepUp(page: Page): Promise<void> {
  const dialog = page.getByRole("dialog", { name: "Confirmer votre identité" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Code de vérification").fill(FAKE_TOTP);
  await expect(dialog).toBeHidden();
}
