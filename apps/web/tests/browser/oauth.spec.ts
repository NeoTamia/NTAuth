// P7 in the browser (spec 5.2, SEC-08 browser side): sign-in with the signed request, organization
// selection (manual, automatic, none), consent and its refusal, expired and tampered requests.
import { expect, test } from "@playwright/test";
import { IDS, RP_REDIRECT_URI, signedQuery } from "../support/fixtures";
import { expectAccessible, open, resetFake, signIn, USERS, watchCsp } from "./support";

test.describe("P7 OAuth journey", () => {
  test("two eligible organizations: sign-in, choice, consent, code returned to the client", async ({ page }) => {
    await resetFake("default");
    const csp = watchCsp(page);
    const query = signedQuery();
    await open(page, `/sign-in?${query}`);
    await expect(page.getByTestId("oauth-client-banner")).toContainText("Connexion à NTScout");
    await expectAccessible(page);

    const signInRequest = page.waitForRequest(request => request.url().endsWith("/api/auth/sign-in/email"));
    const contextRequest = page.waitForRequest(request =>
      request.url().endsWith("/api/v1/oauth/authorization-context")
    );
    await signIn(page, USERS.alice, `/sign-in?${query}`);
    await expect(page).toHaveURL(/\/select-organization\?/);
    // The signed request is passed on byte for byte, at sign-in and to the authorization context.
    expect((await signInRequest).postDataJSON()).toMatchObject({ oauth_query: query });
    expect((await contextRequest).postDataJSON()).toEqual({ oauthQuery: query });
    await expect(page.getByRole("heading", { name: "Choisissez une organisation" })).toBeVisible();
    await expectAccessible(page);

    await page.getByText("Globex").click();
    await page.getByRole("button", { name: "Continuer" }).click();
    await expect(page).toHaveURL(/\/consent\?/);
    await expect(page.getByTestId("consent-organization")).toHaveText("Globex");
    await expect(page.getByTestId("consent-scopes")).toContainText("Accéder à NTScout");
    await expectAccessible(page);

    await page.getByRole("button", { name: "Autoriser" }).click();
    await page.waitForURL(url => url.href.startsWith(RP_REDIRECT_URI));
    const callback = new URL(page.url());
    expect(callback.searchParams.get("code")).toBe("fake-authorization-code");
    expect(callback.searchParams.get("state")).toBe("state-p7");
    expect(csp).toEqual([]);
  });

  test("a single eligible organization is selected automatically and recalled on consent (D10)", async ({ page }) => {
    await resetFake("single-org");
    await signIn(page, USERS.alice, `/sign-in?${signedQuery()}`);
    await expect(page).toHaveURL(/\/consent\?/);
    await expect(page.getByTestId("consent-organization")).toHaveText("Acme");
    await expect(page.getByRole("link", { name: "Changer" })).toHaveCount(0);
  });

  test("consent already given for this organization is not asked again (D9)", async ({ page }) => {
    await resetFake("consented");
    await signIn(page, USERS.alice, `/sign-in?${signedQuery({ organizationId: IDS.acme })}`);
    await expect(page.getByRole("radio", { name: /Acme/ })).toBeChecked();
    await page.getByRole("button", { name: "Continuer" }).click();
    await page.waitForURL(url => url.href.startsWith(RP_REDIRECT_URI));
    expect(new URL(page.url()).searchParams.get("code")).toBe("fake-authorization-code");
  });

  test("no eligible organization: empty state, then access_denied for the client", async ({ page }) => {
    await resetFake("no-org");
    await signIn(page, USERS.alice, `/sign-in?${signedQuery()}`);
    await expect(page.getByTestId("no-eligible-organization")).toContainText(
      "Aucune de vos organisations n'a accès à NTScout. Demandez un accès à un administrateur."
    );
    await expectAccessible(page);
    await page.getByRole("button", { name: "Revenir à l'application" }).click();
    await page.waitForURL(url => url.href.startsWith(RP_REDIRECT_URI));
    expect(new URL(page.url()).searchParams.get("error")).toBe("access_denied");
  });

  test("refusing consent returns access_denied", async ({ page }) => {
    await resetFake("single-org");
    await signIn(page, USERS.alice, `/sign-in?${signedQuery()}`);
    await expect(page).toHaveURL(/\/consent\?/);
    await page.getByRole("button", { name: "Refuser" }).click();
    await page.waitForURL(url => url.href.startsWith(RP_REDIRECT_URI));
    expect(new URL(page.url()).searchParams.get("error")).toBe("access_denied");
  });

  test("an expired request shows the message without a form", async ({ page }) => {
    await resetFake();
    await open(page, `/sign-in?${signedQuery({ expiresInSeconds: -5 })}`);
    await expect(page.getByTestId("oauth-expired")).toContainText("La demande de connexion a expiré");
    await expect(page.getByLabel("Email")).toHaveCount(0);
    await expectAccessible(page);
  });

  test("a tampered request is refused at sign-in and shown as expired", async ({ page }) => {
    await resetFake();
    await signIn(page, USERS.alice, `/sign-in?${signedQuery({ tampered: true })}`);
    await expect(page.getByTestId("oauth-expired")).toBeVisible();
  });

  test("keyboard only: sign-in, organization and consent", async ({ page, isMobile }) => {
    test.skip(isMobile, "keyboard journey runs on desktop");
    await resetFake("default");
    await open(page, `/sign-in?${signedQuery()}`);
    await page.getByLabel("Email").focus();
    await page.keyboard.type(USERS.alice);
    await page.keyboard.press("Tab");
    await expect(page.getByLabel("Mot de passe", { exact: true })).toBeFocused();
    await page.keyboard.type("Correct-Horse-Battery-42");
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/select-organization\?/);
    await expect(page.getByRole("radio").first()).toBeAttached();
    await page.getByRole("radio").first().focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.getByRole("radio", { name: /Globex/ })).toBeChecked();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/consent\?/);
    await page.getByRole("button", { name: "Autoriser" }).focus();
    await page.keyboard.press("Enter");
    await page.waitForURL(url => url.href.startsWith(RP_REDIRECT_URI));
  });

  test("non-redirectable error page shows the code, never a client link", async ({ page }) => {
    await open(page, "/error?error=invalid_client&request_id=5e1d2c3b-4a59-4687-9a0b-000000000001");
    await expect(page.getByTestId("oauth-error")).toContainText("invalid_client");
    await expect(page.getByTestId("oauth-error")).toContainText("Cette application n'est pas reconnue par NTAuth.");
    await expect(page.getByTestId("oauth-error").getByRole("link")).toHaveCount(0);
    await expectAccessible(page);
  });
});
