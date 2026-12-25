// Platform administration and audit in the browser: P2 (enrollment redirect, step-up and replay),
// OAuth client creation with a secret shown once, and P10 (organization audit for an owner).
import { expect, test, type Page } from "@playwright/test";
import { IDS } from "../support/fixtures";
import { expectAccessible, FAKE_TOTP, open, resetFake, signIn, USERS } from "./support";

/** Signs Camille in and elevates the session through the step-up dialog opened by /admin. */
async function signInElevated(page: Page): Promise<void> {
  await signIn(page, USERS.admin);
  await expect(page).toHaveURL(/\/account$/);
  await open(page, "/admin");
  const dialog = page.getByRole("dialog", { name: "Confirmer votre identité" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Code de vérification").fill(FAKE_TOTP);
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("admin-alerts")).toBeVisible();
}

test.describe("P2 platform admin sign-in and step-up", () => {
  test.beforeEach(async () => {
    await resetFake();
  });

  test("a platform admin without MFA is sent to enrollment (428)", async ({ page }) => {
    await signIn(page, "new.admin@neotamia.test");
    await expect(page).toHaveURL(/\/account$/);
    await open(page, "/admin/users");
    await expect(page).toHaveURL(/\/account\/security\/mfa\?redirect=/);
    await expect(page.getByText("Obligatoire pour votre compte")).toBeVisible();
  });

  test("step-up: wrong code, then the right one replays the request and shows admin mode", async ({ page }) => {
    await signIn(page, USERS.admin);
    await expect(page).toHaveURL(/\/account$/);
    await open(page, "/admin");
    const dialog = page.getByRole("dialog", { name: "Confirmer votre identité" });
    await expect(dialog).toBeVisible();
    await expectAccessible(page);

    await dialog.getByLabel("Code de vérification").fill("000000");
    await expect(dialog.getByText("Code incorrect.")).toBeVisible();
    await dialog.getByLabel("Code de vérification").fill(FAKE_TOTP);
    await expect(dialog).toBeHidden();

    // The pending request was replayed once: the alerts are loaded.
    await expect(page.getByTestId("admin-alerts")).toContainText("Rotation de la clé de signature proche");
    // NTAUTH-132: failed emails, recipient masked, never the content.
    await expect(page.getByTestId("email-failures")).toContainText("z•••@neotamia.test");
    await expect(page.getByTestId("email-failures")).toContainText("SMTP_REJECTED");
    await expect(page.getByTestId("elevation-badge").filter({ visible: true })).toContainText(
      "Mode administrateur : 10 min"
    );

    await open(page, "/admin/users");
    await expect(page.getByTestId("user-table")).toContainText("Alice Durand");
    await expectAccessible(page);
  });

  test("users: filters stay in the URL and the record refuses self-modification", async ({ page }) => {
    await signInElevated(page);
    await open(page, "/admin/users?status=suspended");
    await expect(page.getByTestId("user-table")).toContainText("Zoé Petit");
    await expect(page.getByTestId("user-table")).not.toContainText("Alice Durand");

    await open(page, "/admin/users/u-camille");
    await expect(page.getByText("Vous consultez votre propre compte")).toBeVisible();
    await expect(page.getByRole("button", { name: "Suspendre" })).toHaveCount(0);

    await open(page, "/admin/users/u-alice");
    await page.getByRole("button", { name: "Supprimer le compte" }).click();
    const confirm = page.getByRole("dialog", { name: /Supprimer définitivement/ });
    await expect(confirm.getByRole("button", { name: "Supprimer le compte" })).toBeDisabled();
    await confirm.getByLabel(/Saisissez alice@acme\.test pour confirmer/).fill("alice@acme.test");
    await confirm.getByRole("button", { name: "Supprimer le compte" }).click();
    await expect(confirm).toBeHidden();
    await expect(page.getByTestId("user-status")).toHaveText("Supprimé");
  });
});

test.describe("OAuth clients", () => {
  test("creating a confidential client shows its secret once", async ({ page }) => {
    await resetFake();
    await signInElevated(page);
    await open(page, "/admin/oauth-clients");
    await expect(page.getByTestId("oauth-client-table")).toContainText("NTScout");
    await page.getByRole("button", { name: "Créer un client" }).first().click();

    const dialog = page.getByRole("dialog", { name: "Créer un client OAuth" });
    await dialog.getByText("Confidentiel", { exact: true }).click();
    await dialog.getByLabel("Identifiant du client").fill("reporting-api");
    await dialog.getByLabel("Service").selectOption("ntscout");
    await dialog.getByLabel("Nom affiché").fill("API de rapports");
    await dialog.getByLabel("Adresses de retour (redirect URIs)").fill("http://reports.example.test/callback");
    await dialog.getByRole("button", { name: "Créer le client" }).click();
    await expect(dialog.getByText(/Ligne 1 : HTTPS obligatoire/)).toBeVisible();

    await dialog.getByLabel("Adresses de retour (redirect URIs)").fill("https://reports.example.test/callback");
    await dialog.getByRole("button", { name: "Créer le client" }).click();

    const secret = page.getByRole("dialog", { name: "Secret du client reporting-api" });
    await expect(secret.getByTestId("client-secret")).toHaveText(/^ntauth_client_/);
    await expectAccessible(page);
    await page.keyboard.press("Escape");
    await expect(secret).toBeVisible();
    await expect(secret.getByRole("button", { name: "Fermer" })).toBeDisabled();
    await secret.getByLabel("J'ai stocké ce secret dans un endroit sûr.").check();
    await secret.getByRole("button", { name: "Fermer" }).click();
    await expect(page).toHaveURL(/\/admin\/oauth-clients\/reporting-api$/);
    await expect(page.getByTestId("client-secret")).toHaveCount(0);
  });

  test("signing keys show the next rotation and accept an emergency rotation", async ({ page }) => {
    await resetFake();
    await signInElevated(page);
    await open(page, "/admin/signing-keys");
    await expect(page.getByTestId("signing-key-table")).toContainText("kid-2026-10-01-a1b2");
    await page.getByRole("button", { name: "Rotation d'urgence" }).click();
    const dialog = page.getByRole("dialog", { name: "Rotation d'urgence de la clé de signature" });
    await dialog.getByRole("button", { name: "Lancer la rotation" }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByTestId("signing-key-table").getByText("Active")).toHaveCount(1);
    await expectAccessible(page);
  });
});

test.describe("P10 organization audit", () => {
  test("an owner filters, paginates, opens an event and exports", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.owner);
    await expect(page).toHaveURL(/\/account$/);
    await open(page, `/orgs/${IDS.acme}/audit`);
    const table = page.getByTestId("audit-table");
    await expect(table.locator("tbody tr")).toHaveCount(50);
    await page.getByRole("button", { name: "Charger plus" }).click();
    await expect(table.locator("tbody tr")).toHaveCount(52);
    await expectAccessible(page);

    await page.getByLabel("Résultat").selectOption("denied");
    await expect(page).toHaveURL(/outcome=denied/);
    await expect(table.locator("tbody tr")).toHaveCount(6);

    await table
      .getByRole("button", { name: /Voir le détail/ })
      .first()
      .click();
    const detail = page.getByTestId("audit-detail");
    await expect(detail).toContainText("role_insufficient");
    await expect(detail.getByTestId("audit-request-id")).toHaveText(/^[0-9a-f-]{36}$/);
    await page.keyboard.press("Escape");

    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: "Exporter (NDJSON)" }).click();
    expect((await download).suggestedFilename()).toMatch(/^audit-.*\.ndjson$/);
    await expect(page.getByTestId("export-done")).toContainText("6 lignes");
  });

  test("a member without any audit scope sees the empty scope state", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.alice);
    await expect(page).toHaveURL(/\/account$/);
    await open(page, "/admin/audit");
    await expect(page.getByText("Vous n'avez accès à aucun journal d'audit")).toBeVisible();
  });
});
