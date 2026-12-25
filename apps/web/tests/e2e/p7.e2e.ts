// P7 end to end (spec 1.4, SEC-08), desktop and mobile, on the real stack: the NTScout test RP
// starts the authorization, the user signs in on /sign-in, picks an organization, consents, the RP
// exchanges the code, verifies the ID token and calls the test resource server, which checks the
// access token with @neotamia/elysia-auth and asks NTAuth for the effective policies.
import { expect, test, type Page } from "@playwright/test";
import {
  ISSUER,
  ORGANIZATIONS,
  PASSWORD,
  RP_ORIGIN,
  open,
  rpProbe,
  rpSession,
  signInHere,
  signOutHere,
  totp,
  userOf,
  watchCsp,
} from "./support";

async function startAtRp(page: Page, query = ""): Promise<void> {
  await page.goto(`${RP_ORIGIN}/login${query}`);
  await expect(page).toHaveURL(/\/sign-in\?/);
  await expect(page.getByTestId("oauth-client-banner")).toContainText("NTScout");
}

/**
 * Reloads the RP page until the resource server reaches `decision`: its local policy cache
 * (elysia-auth, 5 s) is the bound P7 step 10 sets on a revocation. Returns the elapsed time.
 */
async function decisionWithin(page: Page, decision: "Allow" | "Deny", timeout: number): Promise<number> {
  const startedAt = Date.now();
  await expect(async () => {
    await page.reload();
    await expect(page.getByTestId("rp-decision")).toHaveText(decision, { timeout: 200 });
  }).toPass({ timeout, intervals: [250] });
  return Date.now() - startedAt;
}

async function expectDecision(page: Page, decision: "Allow" | "Deny"): Promise<void> {
  await page.waitForURL(url => url.href.startsWith(`${RP_ORIGIN}/app`));
  await expect(page.getByTestId("rp-decision")).toHaveText(decision);
}

test.describe("P7 NTScout journey", () => {
  test("P7 SEC-08 two organizations: sign-in, choice, consent, token, resource server Allow, refresh, logout", async ({
    page,
  }, testInfo) => {
    const csp = watchCsp(page);
    const email = userOf("p7", testInfo);
    await startAtRp(page);
    await signInHere(page, email);

    await expect(page).toHaveURL(/\/select-organization\?/);
    await expect(page.getByRole("heading", { name: "Choisissez une organisation" })).toBeVisible();
    await page.getByText("Acme").click();
    await page.getByRole("button", { name: "Continuer" }).click();
    await expect(page).toHaveURL(/\/consent\?/);
    await expect(page.getByTestId("consent-organization")).toHaveText("Acme");
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");

    const session = await rpSession(page);
    expect(session.claims).toMatchObject({
      iss: ISSUER,
      organization_id: ORGANIZATIONS.acme,
      service: "ntscout",
      client_id: "ntscout",
    });
    expect(session.claims?.aud).toContain("urn:neotamia:service:ntscout");
    expect(Number(session.claims?.exp) - Number(session.claims?.iat)).toBe(900);
    expect(session.idClaims?.nonce).toEqual(expect.any(String));
    expect(session.exchanges).toEqual([{ grant: "authorization_code", status: 200 }]);

    // P7 step 9: refresh rotates the token and keeps the organization.
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expectDecision(page, "Allow");
    await expect(page.getByTestId("rp-organization")).toHaveText(ORGANIZATIONS.acme);

    // P7 step 11: RP-initiated logout ends the NTAuth session and comes back to the RP.
    await page.getByRole("link", { name: "Se déconnecter" }).click();
    await page.waitForURL(url => url.href.startsWith(`${RP_ORIGIN}/signed-out`));
    await expect(page.getByTestId("rp-signed-out")).toHaveText("ok");
    await open(page, "/account");
    await expect(page).toHaveURL(/\/sign-in/);

    // D9: the consent given for (user, NTScout, Acme) is not asked again.
    await startAtRp(page);
    await signInHere(page, email);
    await expect(page).toHaveURL(/\/select-organization\?/);
    await page.getByText("Acme").click();
    await page.getByRole("button", { name: "Continuer" }).click();
    await expectDecision(page, "Allow");

    // SEC-21 and 8.2: the code is single use, and replaying it revokes what it issued: the access
    // token at the resource server, and the refresh family.
    expect(await rpProbe(page, "/__rp/replay-code")).toEqual({ status: 400, error: "invalid_grant" });
    expect(await decisionWithin(page, "Deny", 8_000)).toBeLessThan(6_500);
    await expect(page.getByTestId("rp-status-code")).toHaveText("401");
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expect(page.getByTestId("rp-error")).toHaveText("invalid_grant");
    expect(csp).toEqual([]);
  });

  test("P7 SEC-21 a replayed refresh token revokes the whole family", async ({ page }, testInfo) => {
    await startAtRp(page);
    await signInHere(page, userOf("p7", testInfo));
    await page.getByText("Beta").click();
    await page.getByRole("button", { name: "Continuer" }).click();
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expectDecision(page, "Allow");
    expect(await rpProbe(page, "/__rp/replay-refresh")).toEqual({ status: 400, error: "invalid_grant" });
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expect(page.getByTestId("rp-error")).toHaveText("invalid_grant");
  });

  test("D10 a single eligible organization is selected without the page and recalled on consent", async ({
    page,
  }, testInfo) => {
    await startAtRp(page);
    await signInHere(page, userOf("solo", testInfo));
    await expect(page).toHaveURL(/\/consent\?/);
    await expect(page.getByTestId("consent-organization")).toHaveText("Acme");
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");
  });

  test("SEC-22 an organization forced by organization_id is never granted when not eligible", async ({
    page,
  }, testInfo) => {
    // The same user as above holds no grant in Beta: the forced Beta is ignored, Acme is bound.
    await startAtRp(page, `?organization_id=${ORGANIZATIONS.beta}`);
    await signInHere(page, userOf("solo", testInfo));
    await page.waitForURL(url => url.href.startsWith(`${RP_ORIGIN}/app`) || url.pathname === "/consent");
    if (new URL(page.url()).pathname === "/consent") await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");
    expect((await rpSession(page)).claims?.organization_id).toBe(ORGANIZATIONS.acme);
  });

  test("P7 no eligible organization: empty state, then access_denied at the RP", async ({ page }, testInfo) => {
    await startAtRp(page);
    await signInHere(page, userOf("none", testInfo));
    await expect(page.getByTestId("no-eligible-organization")).toBeVisible();
    await page.getByRole("button", { name: "Revenir à l'application" }).click();
    await page.waitForURL(url => url.href.startsWith(`${RP_ORIGIN}/callback`));
    await expect(page.getByTestId("rp-error")).toHaveText("access_denied");
  });

  test("P7 refusing the consent returns access_denied to the RP", async ({ page }, testInfo) => {
    await startAtRp(page);
    await signInHere(page, userOf("refuse", testInfo));
    await expect(page).toHaveURL(/\/consent\?/);
    await page.getByRole("button", { name: "Refuser" }).click();
    await page.waitForURL(url => url.href.startsWith(`${RP_ORIGIN}/callback`));
    await expect(page.getByTestId("rp-error")).toHaveText("access_denied");
  });

  test("SEC-08 the back button during the flow never gets a second code exchanged", async ({ page }, testInfo) => {
    await startAtRp(page);
    await signInHere(page, userOf("back", testInfo));
    await expect(page).toHaveURL(/\/consent\?/);
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");

    await page.goBack();
    await page.waitForLoadState();
    const authorize = page.getByRole("button", { name: "Autoriser" });
    if (await authorize.isVisible().catch(() => false)) {
      await authorize.click();
      await page.waitForLoadState();
    }
    const session = await rpSession(page);
    expect(session.exchanges.filter(exchange => exchange.grant === "authorization_code")).toHaveLength(1);
  });

  test("P7 step 10: a revoked grant is refused by the resource server within the cache TTL, then at refresh", async ({
    page,
    browser,
  }, testInfo) => {
    const email = userOf("revoke", testInfo);
    await startAtRp(page);
    await signInHere(page, email);
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");

    // The platform administrator revokes the grant from the organization's access page (P2 step-up).
    const adminContext = await browser.newContext({ baseURL: testInfo.project.use.baseURL, ignoreHTTPSErrors: true });
    const admin = await adminContext.newPage();
    await open(admin, `/sign-in?redirect=${encodeURIComponent(`/orgs/${ORGANIZATIONS.acme}/access`)}`);
    await signInHere(admin, userOf("admin", testInfo));
    const stepUp = admin.getByRole("dialog", { name: "Confirmer votre identité" });
    await expect(stepUp).toBeVisible();
    await stepUp.getByLabel("Code de vérification").fill(totp());
    await expect(stepUp).toBeHidden();
    await expect(admin.getByTestId("grant-table")).toBeVisible();
    const row = admin.getByRole("row", { name: new RegExp(email.replaceAll(".", "\\.")) });
    await row.getByRole("button", { name: /Actions sur l'accès ntscout/ }).click();
    await admin.getByRole("menuitem", { name: "Révoquer" }).click();
    await admin.getByRole("button", { name: "Révoquer définitivement" }).click();
    await expect(row.getByRole("button", { name: /Actions sur l'accès ntscout/ })).toHaveCount(0);
    await adminContext.close();
    // The local policy cache of elysia-auth lives 5 s; a reload interval on top.
    expect(await decisionWithin(page, "Deny", 8_000)).toBeLessThan(6_500);
    await expect(page.getByTestId("rp-status-code")).toHaveText("403");
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expect(page.getByTestId("rp-error")).toHaveText("invalid_grant");
  });
});

test.describe("P7 refresh after signing out of NTAuth (standard OIDC offline_access)", () => {
  test("P7 SEC-24 with offline_access, NTScout keeps access and refreshes once the NTAuth session ended", async ({
    page,
  }, testInfo) => {
    await startAtRp(page);
    await signInHere(page, userOf("offline", testInfo));
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");
    expect((await rpSession(page)).hasRefreshToken).toBe(true);

    await signOutHere(page);
    // The access token lives with its offline family, not with the NTAuth session.
    await page.goto(`${RP_ORIGIN}/app`);
    await expect(page.getByTestId("rp-decision")).toHaveText("Allow");
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expectDecision(page, "Allow");
    const session = await rpSession(page);
    expect(session.exchanges.at(-1)).toEqual({ grant: "refresh_token", status: 200 });
    expect(session.claims?.sid).toBeUndefined();
    expect(session.claims?.organization_id).toBe(ORGANIZATIONS.acme);
    // Rotation goes on without a session.
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expectDecision(page, "Allow");
    // The NTAuth session itself is gone.
    await open(page, "/account");
    await expect(page).toHaveURL(/\/sign-in/);
  });

  test("P7 SEC-24 without offline_access, NTScout has no refresh token and loses access at NTAuth sign-out", async ({
    page,
  }, testInfo) => {
    await startAtRp(page, "?offline=0");
    await signInHere(page, userOf("online", testInfo));
    await page.getByRole("button", { name: "Autoriser" }).click();
    await expectDecision(page, "Allow");
    const session = await rpSession(page);
    expect(session.hasRefreshToken).toBe(false);
    expect(String(session.claims?.scope).split(" ")).not.toContain("offline_access");

    await signOutHere(page);
    await page.goto(`${RP_ORIGIN}/app`);
    // The local policy cache of elysia-auth lives 5 s; a reload interval on top.
    expect(await decisionWithin(page, "Deny", 8_000)).toBeLessThan(6_500);
    await expect(page.getByTestId("rp-status-code")).toHaveText("401");
    await page.getByRole("button", { name: "Rafraîchir" }).click();
    await expect(page.getByTestId("rp-error")).toHaveText("no_refresh_token");
  });
});

test.describe("SEC-08 and SEC-07 around the journey", () => {
  test("SEC-08 every link sent by email opens a page", async ({ page }) => {
    for (const path of ["/invitations/accept#token=unknown-token", "/reset-password#token=unknown-token"]) {
      const response = await page.goto(path);
      expect(response?.status(), path).toBe(200);
      await page.locator("html[data-hydrated]").waitFor({ state: "attached" });
      // The token left the address bar before any call (fragment removed).
      expect(new URL(page.url()).hash).toBe("");
    }
  });

  test("SEC-07 a form auto-submitted from another origin cannot mutate the API", async ({ page }, testInfo) => {
    // A signed-in user browses a page of another origin (the RP) that posts a form to NTAuth.
    await open(page, "/sign-in");
    await signInHere(page, userOf("solo", testInfo));
    await page.waitForURL(url => !url.pathname.startsWith("/sign-in"));
    await page.goto(`${RP_ORIGIN}/`);
    const answer = page.waitForResponse(response => response.url().endsWith("/api/v1/me"));
    await page.evaluate(target => {
      const form = document.createElement("form");
      form.method = "POST";
      form.action = target;
      form.enctype = "text/plain";
      const input = document.createElement("input");
      input.name = '{"name":"pwned","x":"';
      input.value = '"}';
      form.append(input);
      document.body.append(form);
      form.submit();
    }, `${testInfo.project.use.baseURL}/api/v1/me`);
    expect((await answer).status()).toBe(403);
    expect(PASSWORD).not.toBe("");
  });
});
