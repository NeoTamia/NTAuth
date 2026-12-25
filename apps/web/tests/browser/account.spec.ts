// P4 and account screens in the browser (spec 5.3 and 5.7): password recovery and change, sessions,
// MFA enrollment, profile, SEC-30 headers, no CSP violation and no serious axe violation.
import { expect, test, type Page } from "@playwright/test";
import { VALID_RESET_TOKEN } from "../support/fixtures";
import { expectAccessible, FAKE_PASSWORD, FAKE_TOTP, open, resetFake, signIn, USERS, watchCsp } from "./support";

async function signedInAsAlice(page: Page, path: string) {
  await signIn(page, USERS.alice, `/sign-in?redirect=${encodeURIComponent(path)}`);
  await expect(page).toHaveURL(new RegExp(`${path.replaceAll("/", "\\/")}$`));
  await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
}

test.beforeEach(async () => {
  await resetFake("default");
});

test.describe("P4 password recovery", () => {
  test("forgot password answers the same way whatever the address", async ({ page }) => {
    const csp = watchCsp(page);
    const confirmationFor = async (email: string) => {
      await open(page, "/forgot-password");
      await page.getByLabel("Email").fill(email);
      await page.getByRole("button", { name: "Envoyer le lien" }).click();
      const sent = page.getByTestId("forgot-sent");
      await expect(sent).toBeVisible();
      return ((await sent.textContent()) ?? "").replace(email, "<email>");
    };
    const texts = [await confirmationFor(USERS.alice), await confirmationFor("nobody@nowhere.test")];
    expect(texts[0]).toBe(texts[1]);
    await expectAccessible(page);
    expect(csp).toEqual([]);
  });

  test("reset with the emailed link: the token leaves the URL, then sign-in", async ({ page }) => {
    const csp = watchCsp(page);
    await open(page, `/reset-password#token=${VALID_RESET_TOKEN}`);
    await expect(page.getByLabel("Nouveau mot de passe")).toBeVisible();
    expect(page.url()).not.toContain("token");
    await expectAccessible(page);
    await page.getByLabel("Nouveau mot de passe").fill("Un-nouveau-mot-de-passe-1");
    await page.getByLabel("Confirmer le mot de passe").fill("Un-nouveau-mot-de-passe-1");
    await page.getByRole("button", { name: "Enregistrer le mot de passe" }).click();
    await expect(page.getByTestId("reset-done")).toContainText("Toutes vos sessions ont été fermées");
    await page.getByRole("link", { name: "Se connecter" }).click();
    await expect(page).toHaveURL(/\/sign-in$/);
    expect(csp).toEqual([]);
  });

  test("a used or unknown token shows the expired link message", async ({ page }) => {
    await open(page, "/reset-password#token=unknown_token_0123456789abcdefghijklm");
    await page.getByLabel("Nouveau mot de passe").fill("Un-nouveau-mot-de-passe-1");
    await page.getByLabel("Confirmer le mot de passe").fill("Un-nouveau-mot-de-passe-1");
    await page.getByRole("button", { name: "Enregistrer le mot de passe" }).click();
    await expect(page.getByTestId("reset-invalid")).toContainText("Ce lien n'est plus valable");
    await expect(page.getByRole("link", { name: "Demander un nouveau lien" })).toBeVisible();
  });
});

test.describe("account", () => {
  test("profile: the name can be changed, the email cannot", async ({ page }) => {
    const csp = watchCsp(page);
    await signedInAsAlice(page, "/account");
    await expect(page.getByTestId("account-name")).toHaveText("Alice Durand");
    await expect(page.getByText("L'adresse email ne peut pas être modifiée.")).toBeVisible();
    await expectAccessible(page);
    await page.getByRole("button", { name: "Modifier" }).click();
    await page.getByLabel("Nom").fill("Alice Martin");
    await page.getByRole("button", { name: "Enregistrer" }).click();
    await expect(page.getByTestId("account-name")).toHaveText("Alice Martin");
    expect(csp).toEqual([]);
  });

  test("password change: wrong current password at the field, then success", async ({ page }) => {
    await signedInAsAlice(page, "/account/security");
    await page.getByLabel("Mot de passe actuel").fill("not-my-password");
    await page.getByLabel("Nouveau mot de passe", { exact: true }).fill("Un-autre-mot-de-passe-1");
    await page.getByLabel("Confirmer le nouveau mot de passe").fill("Un-autre-mot-de-passe-1");
    await page.getByRole("button", { name: "Changer le mot de passe" }).click();
    await expect(page.getByText("Le mot de passe actuel est incorrect.")).toBeVisible();
    await expect(page.getByLabel("Mot de passe actuel")).toBeFocused();
    await page.getByLabel("Mot de passe actuel").fill(FAKE_PASSWORD);
    await page.getByLabel("Nouveau mot de passe", { exact: true }).fill("Un-autre-mot-de-passe-1");
    await page.getByLabel("Confirmer le nouveau mot de passe").fill("Un-autre-mot-de-passe-1");
    await page.getByRole("button", { name: "Changer le mot de passe" }).click();
    await expect(page.getByTestId("password-changed")).toContainText("Vos autres sessions ont été fermées");
  });

  test("sessions: the current one is marked, another one can be revoked", async ({ page, browser }) => {
    const other = await browser.newContext();
    await signIn(await other.newPage(), USERS.alice);
    await signedInAsAlice(page, "/account/security");
    const list = page.getByTestId("session-list");
    await expect(list.getByRole("listitem")).toHaveCount(2);
    await expect(list).toContainText("Cette session");
    await expectAccessible(page);
    await list.getByRole("button", { name: /^Révoquer la session/ }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("sera déconnecté immédiatement");
    await dialog.getByRole("button", { name: "Révoquer la session" }).click();
    await expect(page.getByText("Aucune autre session active.")).toBeVisible();
    await other.close();
  });

  test("MFA enrollment: QR code and secret, then the code; the secret disappears", async ({ page }) => {
    const csp = watchCsp(page);
    await signedInAsAlice(page, "/account/security/mfa");
    // Client-side navigation: wait for the MFA screen before typing (the sign-in form has the same label).
    await expect(page.getByRole("heading", { name: "Activer la double authentification" })).toBeVisible();
    await page.getByLabel("Mot de passe", { exact: true }).fill(FAKE_PASSWORD);
    await page.getByRole("button", { name: "Continuer" }).click();
    await expect(page.getByRole("img", { name: /Code QR/ })).toBeVisible();
    await expect(page.getByTestId("mfa-secret")).toBeVisible();
    await expectAccessible(page);
    await page.getByLabel("Code de vérification").fill(FAKE_TOTP);
    await expect(page.getByText("Appareil confirmé")).toBeVisible();
    await expect(page.getByTestId("mfa-secret")).toHaveCount(0);
    await expect(page.getByText("Double authentification activée").first()).toBeVisible();
    // NTAUTH-132: the verification date of the enrollment.
    await expect(page.getByText(/Appareil enregistré le/)).toBeVisible();
    expect(csp).toEqual([]);
  });

  test("mobile: the navigation sheet opens from the menu button", async ({ page, isMobile }) => {
    test.skip(!isMobile, "small screens only");
    await signedInAsAlice(page, "/account");
    await page.getByRole("button", { name: "Ouvrir la navigation" }).click();
    const sheet = page.getByRole("dialog", { name: "Navigation" });
    await expect(sheet).toBeVisible();
    await sheet.getByRole("link", { name: "Sécurité" }).click();
    await expect(page).toHaveURL(/\/account\/security$/);
    await expect(sheet).toBeHidden();
  });
});

test.describe("SEC-30 browser headers", () => {
  for (const path of ["/sign-in", "/reset-password"]) {
    test(`security headers on ${path}`, async ({ page }) => {
      const response = await page.goto(path);
      const headers = response?.headers() ?? {};
      const csp = headers["content-security-policy"] ?? "";
      const scriptSrc = csp.split(";").find(directive => directive.trim().startsWith("script-src")) ?? "";
      expect(scriptSrc).toContain("'nonce-");
      expect(scriptSrc).not.toContain("unsafe-inline");
      expect(csp).not.toContain("unsafe-eval");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(headers["referrer-policy"]).toBe("no-referrer");
      expect(headers["x-content-type-options"]).toBe("nosniff");
      expect(headers["permissions-policy"]).toContain("camera=()");
      expect(headers["cross-origin-opener-policy"]).toBe("same-origin");
    });
  }
});
