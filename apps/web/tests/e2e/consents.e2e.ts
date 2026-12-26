// NTAUTH-138 end to end: the user revokes the NTScout consent from « Applications connectées » and
// the test RP loses access at once, including the offline_access family that outlived the NTAuth
// session: the resource server refuses the access token, the refresh is refused.
import { expect, test, type Page } from "@playwright/test";
import { RP_ORIGIN, open, rpSession, signInHere, signOutHere, userOf } from "./support";

async function expectDecision(page: Page, decision: "Allow" | "Deny"): Promise<void> {
  await page.waitForURL(url => url.href.startsWith(`${RP_ORIGIN}/app`));
  await expect(page.getByTestId("rp-decision")).toHaveText(decision);
}

/** Reloads the RP page until the resource server reaches `decision` (elysia-auth caches 5 s). */
async function decisionWithin(page: Page, decision: "Allow" | "Deny", timeout: number): Promise<number> {
  const startedAt = Date.now();
  await expect(async () => {
    await page.reload();
    await expect(page.getByTestId("rp-decision")).toHaveText(decision, { timeout: 200 });
  }).toPass({ timeout, intervals: [250] });
  return Date.now() - startedAt;
}

test.describe("NTAUTH-138 connected applications", () => {
  test("SEC-24 revoking the NTScout consent ends its offline_access family and its access token", async ({
    page,
  }, testInfo) => {
    const email = userOf("consent", testInfo);
    await page.goto(`${RP_ORIGIN}/login`);
    await expect(page).toHaveURL(/\/sign-in\?/);
    await signInHere(page, email);
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");
    expect((await rpSession(page)).hasRefreshToken).toBe(true);

    // offline_access: the family outlives the NTAuth session, and its token carries no `sid`.
    await signOutHere(page);
    await page.goto(`${RP_ORIGIN}/app`);
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expectDecision(page, "Allow");
    expect((await rpSession(page)).claims?.sid).toBeUndefined();

    // Back on NTAuth: the consent is listed, then revoked after confirmation.
    await open(page, "/account/applications");
    await expect(page).toHaveURL(/\/sign-in/);
    await signInHere(page, email);
    await expect(page).toHaveURL(/\/account\/applications$/);
    const entry = page.getByTestId("application-ntscout");
    await expect(entry).toContainText("NTScout");
    await expect(entry).toContainText("Acme");
    await entry.getByRole("button", { name: /Révoquer l'accès de NTScout/ }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("y compris l'accès qu'elle garde après votre déconnexion");
    await dialog.getByRole("button", { name: "Révoquer l'accès" }).click();
    await expect(page.getByTestId("applications-empty")).toBeVisible();

    // The RP loses access: the access token is refused, then the refresh.
    await page.goto(`${RP_ORIGIN}/app`);
    expect(await decisionWithin(page, "Deny", 8_000)).toBeLessThan(6_500);
    await expect(page.getByTestId("rp-status-code")).toHaveText("401");
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expect(page.getByTestId("rp-error")).toHaveText("invalid_grant");

    // A new authorization asks for consent again.
    await page.goto(`${RP_ORIGIN}/login`);
    await expect(page.getByRole("button", { name: "Autoriser" })).toBeVisible();
    await expect(page).toHaveURL(/\/consent\?/);
  });
});
