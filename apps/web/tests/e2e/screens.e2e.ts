// oxlint-disable eslint/no-await-in-loop -- pages are visited one after another on purpose.
// The screens of lot L6 that the in-memory adapter suite covered and journeys.e2e.ts does not, on the
// real API with the data of e2e-seed.ts: platform administration (users, OAuth clients, signing
// keys), audit scopes, the rules an organization admin meets, the member and group pages, keyboard
// journeys and the mobile navigation. Every user belongs to the running project.
import { expect, test, type Locator, type Page } from "@playwright/test";
import { emailedLink, expectAccessible, open, PASSWORD, projectOrganization, signInHere, stepUpHere } from "./support";

const emailOf = (who: string, project: string) => `${who}.${project}@e2e.test`;

async function signInAs(page: Page, email: string, path = "/sign-in"): Promise<void> {
  await open(page, path);
  await signInHere(page, email);
  await page.waitForURL(url => !url.pathname.startsWith("/sign-in"));
}

/** Signs an enrolled platform administrator in and elevates the session through /admin. */
async function signInElevated(page: Page, who: string, project: string): Promise<void> {
  await signInAs(page, emailOf(who, project));
  await open(page, "/admin");
  await stepUpHere(page);
  await expect(page.getByTestId("admin-alerts")).toBeVisible();
}

/** The visible row or card of `table` that shows `text`. */
const rowOf = (table: Locator, text: string) => table.locator("tr, li").filter({ hasText: text, visible: true });

/** Presses Tab until `target` has the focus. */
async function tabTo(page: Page, target: Locator, limit = 30): Promise<void> {
  for (let step = 0; step < limit; step += 1) {
    if (await target.evaluate(element => element === document.activeElement)) return;
    await page.keyboard.press("Tab");
  }
  await expect(target).toBeFocused();
}

test.describe("platform administration", () => {
  test("users: filters stay in the URL, the own record refuses self-modification, deletion is confirmed", async ({
    page,
  }, testInfo) => {
    const project = testInfo.project.name;
    await signInElevated(page, "users", project);
    await open(page, "/admin/users?status=suspended");
    const table = page.getByTestId("user-table");
    await expect(table).toContainText("Zoé Petit");
    await expect(table).not.toContainText("Olivia Owner");
    await expectAccessible(page);

    // Both projects seed an administrator of that name: pick this project's own account.
    const own = emailOf("users", project);
    await open(page, `/admin/users?q=${encodeURIComponent(own)}`);
    await rowOf(table, own).getByRole("link", { name: "Sacha users" }).first().click();
    await expect(page.getByText("Vous consultez votre propre compte")).toBeVisible();
    await expect(page.getByRole("button", { name: "Suspendre" })).toHaveCount(0);

    const deletable = emailOf("deletable", project);
    await open(page, `/admin/users?q=${encodeURIComponent(deletable)}`);
    await rowOf(table, deletable).getByRole("link", { name: "Hugo Blanc" }).first().click();
    await page.getByRole("button", { name: "Supprimer le compte" }).click();
    const confirm = page.getByRole("dialog", { name: /Supprimer définitivement/ });
    await expect(confirm.getByRole("button", { name: "Supprimer le compte" })).toBeDisabled();
    await confirm.getByLabel(`Saisissez ${deletable} pour confirmer`).fill(deletable);
    await confirm.getByRole("button", { name: "Supprimer le compte" }).click();
    await expect(confirm).toBeHidden();
    await expect(page.getByTestId("user-status")).toHaveText("Supprimé");
  });

  test("creating a confidential client: the redirect URI is checked, the secret is shown once", async ({
    page,
  }, testInfo) => {
    const clientId = `reporting-${testInfo.project.name}`;
    await signInElevated(page, "clients", testInfo.project.name);
    await open(page, "/admin/oauth-clients");
    await expect(page.getByTestId("oauth-client-table")).toContainText("NTScout");
    await page.getByRole("button", { name: "Créer un client" }).first().click();

    const dialog = page.getByRole("dialog", { name: "Créer un client OAuth" });
    await dialog.getByText("Confidentiel", { exact: true }).click();
    await dialog.getByLabel("Identifiant du client").fill(clientId);
    await dialog.getByLabel("Service").selectOption("ntscout");
    await dialog.getByLabel("Nom affiché").fill("API de rapports");
    // HTTP only on the loopback (SEC-34).
    await dialog.getByLabel("Adresses de retour (redirect URIs)").fill("http://reports.example.test/callback");
    await dialog.getByRole("button", { name: "Créer le client" }).click();
    await expect(dialog.getByText(/Ligne 1 : HTTPS obligatoire/)).toBeVisible();

    await dialog.getByLabel("Adresses de retour (redirect URIs)").fill("https://reports.example.test/callback");
    await dialog.getByRole("button", { name: "Créer le client" }).click();
    const secret = page.getByRole("dialog", { name: `Secret du client ${clientId}` });
    await expect(secret.getByTestId("client-secret")).toHaveText(/^ntauth_client_/);
    await expectAccessible(page);
    await page.keyboard.press("Escape");
    await expect(secret).toBeVisible();
    await expect(secret.getByRole("button", { name: "Fermer" })).toBeDisabled();
    await secret.getByLabel("J'ai stocké ce secret dans un endroit sûr.").check();
    await secret.getByRole("button", { name: "Fermer" }).click();
    await expect(page).toHaveURL(new RegExp(`/admin/oauth-clients/${clientId}$`));
    await expect(page.getByTestId("client-secret")).toHaveCount(0);
    await page.reload();
    await expect(page.getByText("API de rapports").first()).toBeVisible();
  });

  test("signing keys: the active key and the next rotation, then an emergency rotation", async ({ page }, testInfo) => {
    await signInElevated(page, "keys", testInfo.project.name);
    await open(page, "/admin/signing-keys");
    const table = page.getByTestId("signing-key-table");
    await expect(table.getByText("Active")).toHaveCount(1);
    const before = (await table.textContent()) ?? "";
    await page.getByRole("button", { name: "Rotation d'urgence" }).click();
    const dialog = page.getByRole("dialog", { name: "Rotation d'urgence de la clé de signature" });
    await dialog.getByRole("button", { name: "Lancer la rotation" }).click();
    await expect(dialog).toBeHidden();
    await expect(table.getByText("Active")).toHaveCount(1);
    await expect(table).not.toHaveText(before);
    await expectAccessible(page);
  });

  test("P10 a member without any audit scope sees the empty scope state", async ({ page }, testInfo) => {
    await signInAs(page, emailOf("member3", testInfo.project.name));
    await open(page, "/admin/audit");
    await expect(page.getByText("Vous n'avez accès à aucun journal d'audit")).toBeVisible();
  });

  test("P10 the organization audit loads its second page", async ({ page }, testInfo) => {
    const organizationId = projectOrganization(testInfo);
    await signInAs(page, emailOf("owner", testInfo.project.name), `/sign-in?redirect=/orgs/${organizationId}/audit`);
    const rows = page.getByTestId("audit-table").locator("tbody tr");
    await expect(rows).toHaveCount(50);
    await expectAccessible(page);
    await page.getByRole("button", { name: "Charger plus" }).click();
    await expect.poll(() => rows.count()).toBeGreaterThan(50);
  });
});

test.describe("P3 and P5 rules in the project's organization", () => {
  test("an admin is never offered the owner role, and has no action on the owner", async ({ page }, testInfo) => {
    const organization = `/orgs/${projectOrganization(testInfo)}`;
    await signInAs(page, emailOf("orgadmin", testInfo.project.name), `/sign-in?redirect=${organization}/invitations`);
    await page.getByRole("button", { name: "Inviter", exact: true }).click();
    await expect(page.locator("#invite-role option")).toHaveText(["Membre", "Administrateur"]);
    await page.keyboard.press("Escape");

    await open(page, `${organization}/members`);
    await expect(page.getByTestId("member-table")).toContainText("Olivia Owner");
    await expect(page.getByRole("button", { name: "Actions pour Olivia Owner" })).toHaveCount(0);
    await page.getByRole("button", { name: "Actions pour Diane Membre" }).click();
    await page.getByRole("menuitem", { name: "Changer le rôle" }).click();
    await expect(page.locator("#member-role option")).toHaveText(["Membre", "Administrateur"]);
  });

  test("the last owner cannot be demoted, even by a platform admin", async ({ page }, testInfo) => {
    const organization = `/orgs/${projectOrganization(testInfo)}`;
    await signInElevated(page, "owners", testInfo.project.name);
    await open(page, `${organization}/members`);
    await page.getByRole("button", { name: "Actions pour Olivia Owner" }).click();
    await page.getByRole("menuitem", { name: "Changer le rôle" }).click();
    const dialog = page.getByRole("dialog", { name: "Changer le rôle de Olivia Owner" });
    await dialog.getByLabel("Rôle").selectOption("admin");
    await dialog.getByRole("button", { name: "Enregistrer" }).click();
    await expect(dialog.getByText("L'organisation doit garder au moins un propriétaire actif.")).toBeVisible();
  });

  test("keyboard only: invite, then accept the emailed invitation", async ({ page, browser, isMobile }, testInfo) => {
    test.skip(isMobile, "keyboard journey runs on desktop");
    const organization = `/orgs/${projectOrganization(testInfo)}`;
    const invitee = `keyboard-${Date.now().toString(36)}.${testInfo.project.name}@e2e.test`;
    await signInAs(page, emailOf("owner", testInfo.project.name), `/sign-in?redirect=${organization}/invitations`);
    const invite = page.getByRole("button", { name: "Inviter", exact: true });
    await expect(invite).toBeVisible();
    await tabTo(page, invite, 60);
    await page.keyboard.press("Enter");
    const email = page.getByRole("dialog").getByLabel("Email");
    await tabTo(page, email);
    await page.keyboard.type(invitee);
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("invitation-table")).toContainText(invitee);

    const link = await emailedLink(invitee, /https?:\/\/[^\s"<]+\/invitations\/accept#token=[A-Za-z0-9_-]+/);
    const inviteeContext = await browser.newContext({ baseURL: testInfo.project.use.baseURL });
    const other = await inviteeContext.newPage();
    await open(other, link.replace(/^https?:\/\/[^/]+/, ""));
    await expect(other.getByTestId("invitation-preview")).toBeVisible();
    await tabTo(other, other.getByLabel("Votre nom"), 20);
    await other.keyboard.type("Léa Clavier");
    await tabTo(other, other.getByLabel("Mot de passe", { exact: true }));
    await other.keyboard.type(PASSWORD);
    await tabTo(other, other.getByLabel("Confirmer le mot de passe"));
    await other.keyboard.type(PASSWORD);
    await other.keyboard.press("Enter");
    await expect(other).toHaveURL(/\/sign-in\?invitation=accepted$/);
    await inviteeContext.close();
  });
});

test.describe("member, group and access pages", () => {
  test("member page: grants, groups and effective policies, then a terminal revocation", async ({ page }, testInfo) => {
    const organization = `/orgs/${projectOrganization(testInfo)}`;
    await signInAs(page, emailOf("owner", testInfo.project.name), `/sign-in?redirect=${organization}/members`);
    await page
      .getByTestId("member-table")
      .getByRole("link", { name: "Alice Durand" })
      .filter({ visible: true })
      .first()
      .click();
    await expect(page.getByRole("heading", { level: 1, name: "Alice Durand" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Analystes" })).toBeVisible();
    await expect(page.getByTestId("effective-policies")).toContainText("Lecture des rapports");
    await expectAccessible(page);

    await page.getByRole("button", { name: "Actions sur l'accès ntscout de Alice Durand" }).click();
    await page.getByRole("menuitem", { name: "Révoquer" }).click();
    const revoke = page.getByRole("dialog", { name: /^Révoquer l'accès ntscout de Alice Durand dans/ });
    await expect(revoke).toContainText("La révocation est définitive");
    await revoke.getByRole("button", { name: "Révoquer définitivement" }).click();
    await expect(revoke).toBeHidden();
    await expect(page.getByRole("cell", { name: "Révoqué", exact: true })).toBeVisible();
  });

  test("a group with attached policies cannot be deleted", async ({ page }, testInfo) => {
    const organization = `/orgs/${projectOrganization(testInfo)}`;
    await signInAs(page, emailOf("owner", testInfo.project.name), `/sign-in?redirect=${organization}/groups`);
    await page.getByRole("link", { name: "Analystes" }).filter({ visible: true }).first().click();
    await expect(page.getByTestId("group-members")).toContainText("Alice Durand");
    await page.getByRole("button", { name: "Supprimer" }).click();
    await expect(page.getByTestId("group-delete-blockers")).toContainText("Lecture des rapports");
  });

  test("organization screens pass the accessibility audit", async ({ page }, testInfo) => {
    const organization = `/orgs/${projectOrganization(testInfo)}`;
    const name = `Orga ${testInfo.project.name}`;
    await signInAs(page, emailOf("owner", testInfo.project.name), "/sign-in?redirect=/orgs");
    await expect(page.getByTestId("org-table")).toContainText(name);
    await expectAccessible(page);
    await open(page, `${organization}/groups`);
    await page.getByRole("link", { name: "Analystes" }).filter({ visible: true }).first().click();
    await expect(page.getByTestId("group-members")).toBeVisible();
    const group = new URL(page.url()).pathname;
    for (const path of [organization, `${organization}/groups`, group, `${organization}/access`]) {
      await open(page, path);
      await expect(page.getByTestId("org-name")).toHaveText(name);
      await expect(page.locator("[aria-busy=true]")).toHaveCount(0);
      await expectAccessible(page);
    }
  });
});

test.describe("account navigation", () => {
  test("mobile: the navigation sheet opens from the menu button", async ({ page, isMobile }, testInfo) => {
    test.skip(!isMobile, "small screens only");
    await signInAs(page, emailOf("nav", testInfo.project.name), "/sign-in?redirect=/account");
    await page.getByRole("button", { name: "Ouvrir la navigation" }).click();
    const sheet = page.getByRole("dialog", { name: "Navigation" });
    await expect(sheet).toBeVisible();
    await sheet.getByRole("link", { name: "Sécurité" }).click();
    await expect(page).toHaveURL(/\/account\/security$/);
    await expect(sheet).toBeHidden();
  });
});
