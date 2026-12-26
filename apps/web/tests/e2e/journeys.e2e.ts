// The browser journeys of lot L6 on the real API with seeded data: P2 step-up and enrollment, P3
// invitation through the real outbox, worker and Mailpit, P4 recovery, P5 member management, P10
// audit, the account screens and SEC-30 headers. The other screens are in screens.e2e.ts.
import { expect, test, type Page } from "@playwright/test";
import { emailedLink, expectAccessible, open, PASSWORD, projectOrganization, signInHere, totp } from "./support";

/** A user seeded for this project by e2e-seed.ts. */
const emailOf = (who: string, project: string) => `${who}.${project}@e2e.test`;

async function signInAs(page: Page, email: string, path = "/sign-in"): Promise<void> {
  await open(page, path);
  await signInHere(page, email);
  await page.waitForURL(url => !url.pathname.startsWith("/sign-in"));
}

const row = (page: Page, name: string) => page.getByRole("row").filter({ hasText: name });

test.describe("P4 password recovery", () => {
  test("P4 forgot answers the same whatever the address; the emailed link resets the password once", async ({
    page,
  }, testInfo) => {
    const email = emailOf("reset", testInfo.project.name);
    const confirmationFor = async (address: string) => {
      await open(page, "/forgot-password");
      await page.getByLabel("Email").fill(address);
      await page.getByRole("button", { name: "Envoyer le lien" }).click();
      const sent = page.getByTestId("forgot-sent");
      await expect(sent).toBeVisible();
      return ((await sent.textContent()) ?? "").replace(address, "<email>");
    };
    expect(await confirmationFor(email)).toBe(await confirmationFor(`nobody.${testInfo.project.name}@e2e.test`));

    const link = await emailedLink(email, /https?:\/\/[^\s"<]+\/reset-password#token=[A-Za-z0-9_-]+/);
    expect(link.startsWith(`${testInfo.project.use.baseURL}/reset-password#token=`)).toBe(true);
    await open(page, link.replace(/^https?:\/\/[^/]+/, ""));
    expect(page.url()).not.toContain("token");
    const next = `Nouveau-${PASSWORD}`;
    await page.getByLabel("Nouveau mot de passe").fill(next);
    await page.getByLabel("Confirmer le mot de passe").fill(next);
    await page.getByRole("button", { name: "Enregistrer le mot de passe" }).click();
    await expect(page.getByTestId("reset-done")).toContainText("Toutes vos sessions ont été fermées");

    // Single use (SEC-25). Leave the page first: the same path with a new hash would not reload it.
    await open(page, "/forgot-password");
    await open(page, link.replace(/^https?:\/\/[^/]+/, ""));
    await page.getByLabel("Nouveau mot de passe").fill(next);
    await page.getByLabel("Confirmer le mot de passe").fill(next);
    await page.getByRole("button", { name: "Enregistrer le mot de passe" }).click();
    await expect(page.getByTestId("reset-invalid")).toContainText("Ce lien n'est plus valable");

    await open(page, "/sign-in");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Mot de passe", { exact: true }).fill(next);
    await page.getByRole("button", { name: "Se connecter" }).click();
    await expect(page).toHaveURL(/\/account$/);
  });
});

test.describe("account", () => {
  test("profile: the name can be changed, the email cannot", async ({ page }, testInfo) => {
    await signInAs(page, emailOf("profile", testInfo.project.name), "/sign-in?redirect=/account");
    await expect(page.getByTestId("account-name")).toHaveText("Alice profile");
    await expect(page.getByText("L'adresse email ne peut pas être modifiée.")).toBeVisible();
    await page.getByRole("button", { name: "Modifier" }).click();
    await page.getByLabel("Nom").fill("Alice Martin");
    await page.getByRole("button", { name: "Enregistrer" }).click();
    await expect(page.getByTestId("account-name")).toHaveText("Alice Martin");
    await page.reload();
    await expect(page.getByTestId("account-name")).toHaveText("Alice Martin");
  });

  test("password change: wrong current password at the field, then success and other sessions closed", async ({
    page,
    browser,
  }, testInfo) => {
    const email = emailOf("password", testInfo.project.name);
    const otherContext = await browser.newContext({ baseURL: testInfo.project.use.baseURL });
    const other = await otherContext.newPage();
    await signInAs(other, email);
    await signInAs(page, email, "/sign-in?redirect=/account/security");
    await page.getByLabel("Mot de passe actuel").fill("not-my-password-at-all");
    await page.getByLabel("Nouveau mot de passe", { exact: true }).fill("Un-autre-mot-de-passe-1");
    await page.getByLabel("Confirmer le nouveau mot de passe").fill("Un-autre-mot-de-passe-1");
    await page.getByRole("button", { name: "Changer le mot de passe" }).click();
    await expect(page.getByText("Le mot de passe actuel est incorrect.")).toBeVisible();
    await page.getByLabel("Mot de passe actuel").fill(PASSWORD);
    await page.getByLabel("Nouveau mot de passe", { exact: true }).fill("Un-autre-mot-de-passe-1");
    await page.getByLabel("Confirmer le nouveau mot de passe").fill("Un-autre-mot-de-passe-1");
    await page.getByRole("button", { name: "Changer le mot de passe" }).click();
    await expect(page.getByTestId("password-changed")).toContainText("Vos autres sessions ont été fermées");
    await open(other, "/account");
    await expect(other).toHaveURL(/\/sign-in/);
    await otherContext.close();
  });

  test("sessions: the current one is marked, another one is revoked at its next request", async ({
    page,
    browser,
  }, testInfo) => {
    const email = emailOf("sessions", testInfo.project.name);
    const otherContext = await browser.newContext({ baseURL: testInfo.project.use.baseURL });
    const other = await otherContext.newPage();
    await signInAs(other, email);
    await signInAs(page, email, "/sign-in?redirect=/account/security");
    const list = page.getByTestId("session-list");
    await expect(list.getByRole("listitem")).toHaveCount(2);
    await expect(list).toContainText("Cette session");
    await list.getByRole("button", { name: /^Révoquer la session/ }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Révoquer la session" }).click();
    await expect(page.getByText("Aucune autre session active.")).toBeVisible();
    // SEC-23: no cookie cache, the revoked session is refused at once.
    await open(other, "/account");
    await expect(other).toHaveURL(/\/sign-in/);
    await otherContext.close();
  });

  test("MFA enrollment: QR code and secret, the real code confirms it, the secret disappears", async ({
    page,
  }, testInfo) => {
    await signInAs(page, emailOf("mfa", testInfo.project.name), "/sign-in?redirect=/account/security/mfa");
    await expect(page.getByRole("heading", { name: "Activer la double authentification" })).toBeVisible();
    await page.getByLabel("Mot de passe", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Continuer" }).click();
    await expect(page.getByRole("img", { name: /Code QR/ })).toBeVisible();
    const secret = ((await page.getByTestId("mfa-secret").textContent()) ?? "").trim();
    expect(secret.replaceAll(" ", "")).toMatch(/^[A-Z2-7]{32}$/);
    await page.getByLabel("Code de vérification").fill(totp(Date.now(), secret));
    await expect(page.getByText("Appareil confirmé")).toBeVisible();
    await expect(page.getByTestId("mfa-secret")).toHaveCount(0);
    await expect(page.getByText("Double authentification activée").first()).toBeVisible();
    // NTAUTH-132: the verification date of the enrollment, read from /mfa/status and /me.
    await expect(page.getByText(/Appareil enregistré le/)).toBeVisible();
    await open(page, "/account/security");
    await expect(page.getByText(/depuis le/)).toBeVisible();
  });
});

test.describe("P2 platform administration", () => {
  test("P2 a platform admin without MFA is sent to enrollment (428)", async ({ page }, testInfo) => {
    await signInAs(page, emailOf("padmin", testInfo.project.name));
    await open(page, "/admin/users");
    await expect(page).toHaveURL(/\/account\/security\/mfa\?redirect=/);
    await expect(page.getByText("Obligatoire pour votre compte")).toBeVisible();
  });

  test("P2 step-up: wrong code, then the real one replays the request and shows admin mode", async ({
    page,
  }, testInfo) => {
    await signInAs(page, emailOf("stepup", testInfo.project.name));
    await open(page, "/admin");
    const dialog = page.getByRole("dialog", { name: "Confirmer votre identité" });
    await expect(dialog).toBeVisible();
    await expectAccessible(page);
    await dialog.getByLabel("Code de vérification").fill("000000");
    await expect(dialog.getByText("Code incorrect.")).toBeVisible();
    await dialog.getByLabel("Code de vérification").fill(totp());
    await expect(dialog).toBeHidden();
    // NTAUTH-137: counted from the elevation, not from the badge's last tick.
    await expect(page.getByTestId("elevation-badge").filter({ visible: true })).toContainText(
      "Mode administrateur : 10 min"
    );
    // NTAUTH-144: a job failed for good still shows its masked recipient, never the address.
    const failures = page.getByTestId("email-failures");
    await expect(failures).toContainText("b•••@e2e.test");
    await expect(failures).toContainText("Abandonné");
    await expect(failures).not.toContainText("bounced@e2e.test");
    await open(page, "/admin/users?q=owner");
    await expect(page.getByTestId("user-table")).toContainText("Olivia Owner");
  });
});

test.describe("P3, P5 and P10 in the project's organization", () => {
  test("P3 an owner invites; the emailed link creates the account once (real worker and SMTP)", async ({
    page,
    browser,
  }, testInfo) => {
    const organizationId = projectOrganization(testInfo);
    const invitee = `invitee-${Date.now().toString(36)}.${testInfo.project.name}@e2e.test`;
    await signInAs(
      page,
      emailOf("owner", testInfo.project.name),
      `/sign-in?redirect=/orgs/${organizationId}/invitations`
    );
    await expectAccessible(page);
    await page.getByRole("button", { name: "Inviter", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: /^Inviter dans/ });
    // An owner may invite another owner.
    await expect(dialog.locator("#invite-role option")).toHaveText(["Membre", "Administrateur", "Propriétaire"]);
    await expectAccessible(page);
    await dialog.getByLabel("Email").fill(invitee);
    await dialog.getByRole("button", { name: "Envoyer l'invitation" }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole("status").filter({ hasText: `Invitation envoyée à ${invitee}.` })).toBeVisible();
    await expect(page.getByTestId("invitation-table")).toContainText(invitee);

    // An address that is already a member is refused at the field.
    await page.getByRole("button", { name: "Inviter", exact: true }).click();
    await dialog.getByLabel("Email").fill(emailOf("member1", testInfo.project.name));
    await dialog.getByRole("button", { name: "Envoyer l'invitation" }).click();
    await expect(dialog.getByText(/déjà membre/)).toBeVisible();
    await dialog.getByRole("button", { name: "Annuler" }).click();

    const link = await emailedLink(invitee, /https?:\/\/[^\s"<]+\/invitations\/accept#token=[A-Za-z0-9_-]+/);
    const path = link.replace(/^https?:\/\/[^/]+/, "");
    const inviteeContext = await browser.newContext({ baseURL: testInfo.project.use.baseURL });
    const other = await inviteeContext.newPage();
    await open(other, path);
    await expect(other.getByTestId("invitation-preview")).toContainText(`Orga ${testInfo.project.name}`);
    await expect(other.getByTestId("invitation-preview")).toContainText("i***@e2e.test");
    // The token leaves the address bar before any call (spec 5.1).
    expect(other.url()).not.toContain("token");
    await expectAccessible(other);
    await other.getByLabel("Votre nom").fill("Léa Roux");
    await other.getByLabel("Mot de passe", { exact: true }).fill(PASSWORD);
    await other.getByLabel("Confirmer le mot de passe").fill(PASSWORD);
    await other.getByRole("button", { name: "Créer mon compte et rejoindre" }).click();
    await expect(other).toHaveURL(/\/sign-in\?invitation=accepted$/);
    await expect(other.getByText("Invitation acceptée. Connectez-vous pour continuer.")).toBeVisible();
    await signInHere(other, invitee);
    await expect(other).toHaveURL(/\/account$/);
    await expect(other.getByText(`Orga ${testInfo.project.name}`).first()).toBeVisible();

    await open(other, path);
    await expect(other.getByTestId("invitation-invalid")).toContainText("Contactez la personne qui vous a invité");
    await inviteeContext.close();
  });

  test("P5 an owner changes a role, suspends and removes members", async ({ page }, testInfo) => {
    const organizationId = projectOrganization(testInfo);
    await signInAs(page, emailOf("owner", testInfo.project.name), `/sign-in?redirect=/orgs/${organizationId}/members`);
    await expect(page.getByTestId("member-table")).toContainText("Bruno Membre");
    await expectAccessible(page);

    await page.getByRole("button", { name: "Actions pour Bruno Membre" }).click();
    await page.getByRole("menuitem", { name: "Changer le rôle" }).click();
    const roleDialog = page.getByRole("dialog", { name: "Changer le rôle de Bruno Membre" });
    await expect(roleDialog.locator("#member-role option")).toHaveText(["Membre", "Administrateur", "Propriétaire"]);
    await roleDialog.getByLabel("Rôle").selectOption("admin");
    await roleDialog.getByRole("button", { name: "Enregistrer" }).click();
    await expect(roleDialog).toBeHidden();
    await expect(row(page, "Bruno Membre")).toContainText("Administrateur");

    await page.getByRole("button", { name: "Actions pour Bruno Membre" }).click();
    await page.getByRole("menuitem", { name: "Suspendre" }).click();
    // Suspension names the target and the organization.
    const suspend = page.getByRole("dialog", { name: `Suspendre Bruno Membre dans Orga ${testInfo.project.name}` });
    await expect(suspend).toContainText(`Plus aucun jeton ni policy effective pour Orga ${testInfo.project.name}`);
    await expectAccessible(page);
    await suspend.getByRole("button", { name: "Suspendre" }).click();
    await expect(suspend).toBeHidden();
    await expect(row(page, "Bruno Membre")).toContainText("Suspendu");

    await page.getByRole("button", { name: "Actions pour Chloé Membre" }).click();
    await page.getByRole("menuitem", { name: /^Retirer/ }).click();
    // Removal lists its consequences.
    const remove = page.getByRole("dialog", { name: /^Retirer Chloé Membre/ });
    await expect(remove).toContainText("Ses accès aux services");
    await expect(remove).toContainText("Les policies qui lui sont attachées directement sont détachées.");
    await expect(remove).toContainText("La personne est retirée des groupes");
    await remove.getByRole("button", { name: "Retirer" }).click();
    await expect(remove).toBeHidden();
    // The real API keeps removed memberships for the history (L2): listed as removed.
    await expect(row(page, "Chloé Membre")).toContainText("Retiré");
    await page.reload();
    await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
    await expect(row(page, "Bruno Membre")).toContainText("Suspendu");

    // Filters stay in the URL.
    await page.getByLabel("Rôle").selectOption("member");
    await expect(page).toHaveURL(/role=member/);
  });

  test("P10 the owner filters the organization audit, opens an event and exports NDJSON", async ({
    page,
  }, testInfo) => {
    const organizationId = projectOrganization(testInfo);
    await signInAs(page, emailOf("owner", testInfo.project.name), `/sign-in?redirect=/orgs/${organizationId}/audit`);
    const table = page.getByTestId("audit-table");
    await expect(table.locator("tbody tr").first()).toBeVisible();
    await page.getByLabel("Résultat").selectOption("success");
    await expect(page).toHaveURL(/outcome=success/);
    await expect(table).toContainText("member.removed");
    await table
      .getByRole("button", { name: /Voir le détail/ })
      .first()
      .click();
    const detail = page.getByTestId("audit-detail");
    await expect(detail.getByTestId("audit-request-id")).toHaveText(/^[0-9a-f-]{36}$/);
    await page.keyboard.press("Escape");
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: "Exporter (NDJSON)" }).click();
    expect((await download).suggestedFilename()).toMatch(/^audit-.*\.ndjson$/);
  });
});

test.describe("SEC-30 browser headers", () => {
  for (const path of ["/sign-in", "/reset-password", "/consent"]) {
    test(`SEC-30 security headers on ${path}`, async ({ page }) => {
      test.skip(process.env.E2E_WEB_DEV === "1", "the CSP nonce is a production build feature");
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
