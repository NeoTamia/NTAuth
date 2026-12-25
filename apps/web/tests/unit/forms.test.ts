// Spec 5.7: password and invitation forms, and the sign-in states of 5.2.
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { mockNuxtImport, mountSuspended } from "@nuxt/test-utils/runtime";
import ResetPasswordPage from "~/pages/reset-password.vue";
import InvitationPage from "~/pages/invitations/accept.vue";
import SignInPage from "~/pages/sign-in.vue";
import { INVITE_NEW_TOKEN, signedQuery, VALID_RESET_TOKEN } from "../support/fixtures";
import { flush, inNuxt, useFakeFetch } from "./helpers";

const { navigateToMock } = vi.hoisted(() => ({ navigateToMock: vi.fn() }));
mockNuxtImport("navigateTo", () => navigateToMock);

let env: ReturnType<typeof useFakeFetch>;
beforeEach(() => {
  navigateToMock.mockReset();
  // Delete rather than reset: the raw query state must be read again from the next URL.
  clearNuxtState(undefined, { reset: false });
});
afterEach(() => {
  env.restore();
  history.replaceState(null, "", "/");
});

/**
 * Puts a signed query in the address bar the way a full page load would. The router is moved to
 * /sign-in first: mountSuspended's own `router.replace` would otherwise rewrite the URL without it.
 */
async function openSignIn(query: string) {
  await inNuxt(() => useRouter().replace("/sign-in"));
  history.replaceState(null, "", `/sign-in?${query}`);
  return mountSuspended(SignInPage, { route: "/sign-in" });
}

function setInput(root: Element, selector: string, value: string) {
  const input = root.querySelector<HTMLInputElement>(selector);
  if (!input) throw new Error(`missing ${selector}`);
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

describe("reset password", () => {
  test("reads the fragment token, removes it from the URL before any call, then resets", async () => {
    env = useFakeFetch();
    history.replaceState(null, "", `/reset-password#token=${VALID_RESET_TOKEN}`);
    const replaceState = vi.spyOn(history, "replaceState");
    const wrapper = await mountSuspended(ResetPasswordPage);
    await flush();
    expect(window.location.hash).toBe("");
    expect(replaceState).toHaveBeenCalled();
    expect(env.calls).toHaveLength(0);
    expect(wrapper.text()).toContain("Au moins 12 caractères");
    setInput(wrapper.element, "#new-password", "Un-nouveau-mot-de-passe");
    setInput(wrapper.element, "#confirm-password", "Un-nouveau-mot-de-passe");
    await wrapper.get("form").trigger("submit");
    await vi.waitFor(() => expect(wrapper.text()).toContain("Mot de passe modifié"));
    expect(env.calls.find(entry => entry.path === "/api/v1/password/reset")?.body).toEqual({
      token: VALID_RESET_TOKEN,
      password: "Un-nouveau-mot-de-passe",
    });
    replaceState.mockRestore();
  });

  test("an unknown token shows the expired link message", async () => {
    env = useFakeFetch();
    history.replaceState(null, "", "/reset-password#token=unknown_token_0123456789abcdefghijklm");
    const wrapper = await mountSuspended(ResetPasswordPage);
    await flush();
    setInput(wrapper.element, "#new-password", "Un-nouveau-mot-de-passe");
    setInput(wrapper.element, "#confirm-password", "Un-nouveau-mot-de-passe");
    await wrapper.get("form").trigger("submit");
    await vi.waitFor(() => expect(wrapper.text()).toContain("Ce lien n'est plus valable"));
    expect(wrapper.find('a[href="/forgot-password"]').exists()).toBe(true);
  });

  test("no token shows the same message", async () => {
    env = useFakeFetch();
    history.replaceState(null, "", "/reset-password");
    const wrapper = await mountSuspended(ResetPasswordPage);
    await flush();
    expect(wrapper.text()).toContain("Ce lien n'est plus valable");
  });
});

describe("invitation", () => {
  test("new account: one account is created even after a double submit", async () => {
    env = useFakeFetch();
    history.replaceState(null, "", `/invitations/accept#token=${INVITE_NEW_TOKEN}`);
    const usersBefore = env.fake.world.users.length;
    const wrapper = await mountSuspended(InvitationPage);
    await vi.waitFor(() => expect(wrapper.text()).toContain("Rejoindre Acme"));
    expect(window.location.hash).toBe("");
    expect(wrapper.text()).toContain("l***@acme.test");
    setInput(wrapper.element, "#invite-name", "Léa Roux");
    setInput(wrapper.element, "#invite-password", "Mot-de-passe-solide-1");
    setInput(wrapper.element, "#invite-confirmation", "Mot-de-passe-solide-1");
    const form = wrapper.get("form");
    await Promise.all([form.trigger("submit"), form.trigger("submit")]);
    await vi.waitFor(() => expect(navigateToMock).toHaveBeenCalledWith("/sign-in?invitation=accepted"));
    await flush();
    expect(env.fake.world.users.length).toBe(usersBefore + 1);
    expect(env.fake.world.users.filter(user => user.email === "lea.roux@acme.test")).toHaveLength(1);
    expect(env.calls.filter(entry => entry.path === "/api/v1/invitations/accept")).toHaveLength(1);
  });

  test("an invalid invitation shows one message and who to contact", async () => {
    env = useFakeFetch();
    history.replaceState(null, "", "/invitations/accept#token=invalid_invitation_0123456789abcdef");
    const wrapper = await mountSuspended(InvitationPage);
    await vi.waitFor(() => expect(wrapper.text()).toContain("Cette invitation n'est plus valable"));
    expect(wrapper.text()).toContain("Contactez la personne qui vous a invité");
  });
});

describe("sign-in", () => {
  test("429 shows the countdown and disables the submit button", async () => {
    env = useFakeFetch();
    env.fake.fail({
      method: "POST",
      path: "/api/auth/sign-in/email",
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: 45,
    });
    history.replaceState(null, "", "/sign-in");
    const wrapper = await mountSuspended(SignInPage);
    setInput(wrapper.element, "#email", "alice@acme.test");
    setInput(wrapper.element, "#password", "anything-at-all");
    await wrapper.get("form").trigger("submit");
    await vi.waitFor(() => expect(wrapper.text()).toContain("Trop de tentatives de connexion."));
    expect(wrapper.text()).toMatch(/Réessayez dans 4[45] s/);
    expect(wrapper.get('button[type="submit"]').attributes("disabled")).toBeDefined();
  });

  test("an expired signed request shows the message without a form", async () => {
    env = useFakeFetch();
    const wrapper = await openSignIn(signedQuery({ expiresInSeconds: -5 }));
    expect(wrapper.text()).toContain("La demande de connexion a expiré");
    expect(wrapper.find("#email").exists()).toBe(false);
  });

  test("a signed request shows the client banner and passes the query unchanged", async () => {
    env = useFakeFetch();
    const query = signedQuery();
    const wrapper = await openSignIn(query);
    await vi.waitFor(() => expect(wrapper.text()).toContain("Connexion à NTScout"));
    setInput(wrapper.element, "#email", "alice@acme.test");
    setInput(wrapper.element, "#password", "wrong-password-123");
    await wrapper.get("form").trigger("submit");
    await vi.waitFor(() => expect(wrapper.text()).toContain("Email ou mot de passe incorrect."));
    expect(env.calls.find(entry => entry.path === "/api/auth/sign-in/email")?.body).toMatchObject({
      oauth_query: query,
    });
  });
});
