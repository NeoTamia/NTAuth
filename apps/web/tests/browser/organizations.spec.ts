// P3 (invitation and activation) and P5 (organization management) in the browser, against the
// in-memory API adapter (spec 5.4 and 5.7): axe audit on each screen, keyboard-only P3 on desktop.
import { expect, test, type Locator, type Page } from "@playwright/test";
import { FAKE_PASSWORD, IDS, INVITE_NEW_TOKEN } from "../support/fixtures";
import { expectAccessible, open, resetFake, signIn, stepUp, USERS } from "./support";

const acme = `/orgs/${IDS.acme}`;

// Keyboard steps are sequential by nature: each Tab depends on the previous focus.
/* oxlint-disable no-await-in-loop */
async function tabTo(page: Page, target: Locator, max = 12): Promise<void> {
  for (let index = 0; index < max; index++) {
    if (await target.evaluate(element => element === document.activeElement)) return;
    await page.keyboard.press("Tab");
  }
  await expect(target).toBeFocused();
}

function row(page: Page, name: string): Locator {
  return page.getByRole("row").filter({ hasText: name });
}

test.describe("P3 invitation and activation", () => {
  test("an owner invites a member; the invitee creates an account from the link", async ({ page, browser }) => {
    await resetFake();
    await signIn(page, USERS.owner, `/sign-in?redirect=${acme}/invitations`);
    await expect(page).toHaveURL(new RegExp(`${acme}/invitations$`));
    await expect(page.getByTestId("invitation-table")).toContainText("lea.roux@acme.test");
    await expectAccessible(page);

    await page.getByRole("button", { name: "Inviter" }).click();
    const dialog = page.getByRole("dialog", { name: "Inviter dans Acme" });
    await expect(dialog).toBeVisible();
    // An owner may invite another owner.
    await expect(dialog.locator("#invite-role option")).toHaveText(["Membre", "Administrateur", "Propriétaire"]);
    await expectAccessible(page);
    await dialog.getByLabel("Email").fill("nina.morel@acme.test");
    await dialog.getByRole("button", { name: "Envoyer l'invitation" }).click();
    await expect(dialog).toBeHidden();
    await expect(
      page.getByRole("status").filter({ hasText: "Invitation envoyée à nina.morel@acme.test." })
    ).toBeVisible();
    await expect(page.getByTestId("invitation-table")).toContainText("nina.morel@acme.test");

    // An address that is already a member is refused at the field.
    await page.getByRole("button", { name: "Inviter" }).click();
    await dialog.getByLabel("Email").fill("alice@acme.test");
    await dialog.getByRole("button", { name: "Envoyer l'invitation" }).click();
    await expect(dialog.getByText("Cette personne est déjà membre d'Acme.")).toBeVisible();
    await dialog.getByRole("button", { name: "Annuler" }).click();

    // The invitee opens the link in another browser.
    const invitee = await browser.newContext();
    const other = await invitee.newPage();
    await open(other, `/invitations/accept#token=${INVITE_NEW_TOKEN}`);
    await expect(other.getByTestId("invitation-preview")).toContainText("Acme");
    await expect(other.getByTestId("invitation-preview")).toContainText("l***@acme.test");
    // The token leaves the address bar before any call (spec 5.1).
    expect(other.url()).not.toContain("token");
    await expectAccessible(other);
    await other.getByLabel("Votre nom").fill("Léa Roux");
    await other.getByLabel("Mot de passe", { exact: true }).fill(FAKE_PASSWORD);
    await other.getByLabel("Confirmer le mot de passe").fill(FAKE_PASSWORD);
    await other.getByRole("button", { name: "Créer mon compte et rejoindre" }).click();
    await expect(other).toHaveURL(/\/sign-in\?invitation=accepted$/);
    await expect(other.getByText("Invitation acceptée. Connectez-vous pour continuer.")).toBeVisible();

    // The link cannot be used twice.
    await open(other, `/invitations/accept#token=${INVITE_NEW_TOKEN}`);
    await expect(other.getByTestId("invitation-invalid")).toContainText("Contactez la personne qui vous a invité");
    await invitee.close();
  });

  test("an admin is never offered the owner role", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.orgAdmin, `/sign-in?redirect=${acme}/invitations`);
    await page.getByRole("button", { name: "Inviter" }).click();
    await expect(page.locator("#invite-role option")).toHaveText(["Membre", "Administrateur"]);
    await page.keyboard.press("Escape");

    await open(page, `${acme}/members`);
    await expect(page.getByTestId("member-table")).toContainText("Olivia Bernard");
    // The owner's row has no action for an admin; other rows do, without "owner".
    await expect(page.getByRole("button", { name: "Actions pour Olivia Bernard" })).toHaveCount(0);
    await page.getByRole("button", { name: "Actions pour Alice Durand" }).click();
    await page.getByRole("menuitem", { name: "Changer le rôle" }).click();
    await expect(page.locator("#member-role option")).toHaveText(["Membre", "Administrateur"]);
  });

  test("keyboard only: invite, then accept the invitation", async ({ page, browser, isMobile }) => {
    test.skip(isMobile, "keyboard journey runs on desktop");
    await resetFake();
    await signIn(page, USERS.owner, `/sign-in?redirect=${acme}/invitations`);
    await expect(page.getByTestId("invitation-table")).toBeVisible();
    await tabTo(page, page.getByRole("button", { name: "Inviter" }), 40);
    await page.keyboard.press("Enter");
    const email = page.getByRole("dialog").getByLabel("Email");
    await tabTo(page, email);
    await page.keyboard.type("hugo.blanc@acme.test");
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("invitation-table")).toContainText("hugo.blanc@acme.test");

    const invitee = await browser.newContext();
    const other = await invitee.newPage();
    await open(other, `/invitations/accept#token=${INVITE_NEW_TOKEN}`);
    await expect(other.getByTestId("invitation-preview")).toBeVisible();
    await tabTo(other, other.getByLabel("Votre nom"), 20);
    await other.keyboard.type("Léa Roux");
    await tabTo(other, other.getByLabel("Mot de passe", { exact: true }));
    await other.keyboard.type(FAKE_PASSWORD);
    await tabTo(other, other.getByLabel("Confirmer le mot de passe"));
    await other.keyboard.type(FAKE_PASSWORD);
    await other.keyboard.press("Enter");
    await expect(other).toHaveURL(/\/sign-in\?invitation=accepted$/);
    await invitee.close();
  });
});

test.describe("P5 organization management", () => {
  test("an owner changes a role, suspends and removes members", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.owner, `/sign-in?redirect=${acme}/members`);
    await expect(page.getByTestId("member-table")).toContainText("Alice Durand");
    await expectAccessible(page);

    // Role change.
    await page.getByRole("button", { name: "Actions pour Alice Durand" }).click();
    await page.getByRole("menuitem", { name: "Changer le rôle" }).click();
    const roleDialog = page.getByRole("dialog", { name: "Changer le rôle de Alice Durand" });
    await expect(roleDialog.locator("#member-role option")).toHaveText(["Membre", "Administrateur", "Propriétaire"]);
    await roleDialog.getByLabel("Rôle").selectOption("admin");
    await roleDialog.getByRole("button", { name: "Enregistrer" }).click();
    await expect(roleDialog).toBeHidden();
    await expect(row(page, "Alice Durand")).toContainText("Administrateur");

    // Suspension names the target and the organization.
    await page.getByRole("button", { name: "Actions pour Alice Durand" }).click();
    await page.getByRole("menuitem", { name: "Suspendre" }).click();
    const suspend = page.getByRole("dialog", { name: "Suspendre Alice Durand dans Acme" });
    await expect(suspend).toContainText("Plus aucun jeton ni policy effective pour Acme");
    await expectAccessible(page);
    await suspend.getByRole("button", { name: "Suspendre" }).click();
    await expect(suspend).toBeHidden();
    await expect(row(page, "Alice Durand")).toContainText("Suspendu");

    // Removal lists its consequences.
    await page.getByRole("button", { name: "Actions pour Bob Lefèvre" }).click();
    await page.getByRole("menuitem", { name: "Retirer d'Acme" }).click();
    const remove = page.getByRole("dialog", { name: "Retirer Bob Lefèvre d'Acme" });
    await expect(remove).toContainText("Ses accès aux services d'Acme sont révoqués.");
    await expect(remove).toContainText("Les policies qui lui sont attachées directement sont détachées.");
    await expect(remove).toContainText("La personne est retirée des groupes d'Acme.");
    await remove.getByRole("button", { name: "Retirer" }).click();
    await expect(remove).toBeHidden();
    await expect(page.getByTestId("member-table")).not.toContainText("Bob Lefèvre");

    // Filters stay in the URL.
    await page.getByLabel("Rôle").selectOption("member");
    await expect(page).toHaveURL(/role=member/);
  });

  test("the last owner cannot be demoted", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.admin, `/sign-in?redirect=${acme}/members`);
    // Platform admin actions need the elevation; reload once elevated so every block loads.
    await stepUp(page);
    await page.reload();
    await expect(page.getByTestId("member-table")).toContainText("Olivia Bernard");
    await page.getByRole("button", { name: "Actions pour Olivia Bernard" }).click();
    await page.getByRole("menuitem", { name: "Changer le rôle" }).click();
    const dialog = page.getByRole("dialog", { name: "Changer le rôle de Olivia Bernard" });
    await dialog.getByLabel("Rôle").selectOption("admin");
    await dialog.getByRole("button", { name: "Enregistrer" }).click();
    await expect(dialog.getByText("L'organisation doit garder au moins un propriétaire actif.")).toBeVisible();
  });

  test("member page: grants, groups and effective policies", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.owner, `/sign-in?redirect=${acme}/members/u-alice`);
    await expect(page.getByRole("heading", { level: 1, name: "Alice Durand" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Analystes" })).toBeVisible();
    await expect(page.getByTestId("effective-policies")).toContainText("Lecture des rapports");
    await expectAccessible(page);

    await page.getByRole("button", { name: "Actions sur l'accès ntscout de Alice Durand" }).click();
    await page.getByRole("menuitem", { name: "Révoquer" }).click();
    const revoke = page.getByRole("dialog", { name: "Révoquer l'accès ntscout de Alice Durand dans Acme" });
    await expect(revoke).toContainText("La révocation est définitive");
    await revoke.getByRole("button", { name: "Révoquer définitivement" }).click();
    await expect(revoke).toBeHidden();
    await expect(page.getByRole("cell", { name: "Révoqué", exact: true })).toBeVisible();
  });

  test("organization screens pass the accessibility audit", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.owner, `/sign-in?redirect=/orgs`);
    await expect(page.getByTestId("org-table")).toContainText("Acme");
    await expectAccessible(page);
    for (const path of [acme, `${acme}/groups`, `${acme}/groups/${IDS.analysts}`, `${acme}/access`]) {
      await open(page, path);
      await expect(page.getByTestId("org-name")).toHaveText("Acme");
      await expect(page.locator("[aria-busy=true]")).toHaveCount(0);
      await expectAccessible(page);
    }
  });

  test("a group with attached policies cannot be deleted", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.owner, `/sign-in?redirect=${acme}/groups/${IDS.analysts}`);
    await expect(page.getByTestId("group-members")).toContainText("Alice Durand");
    await page.getByRole("button", { name: "Supprimer" }).click();
    await expect(page.getByTestId("group-delete-blockers")).toContainText("Lecture des rapports");
  });
});
