import { describe, expect, test, vi } from "vitest";
import { mountSuspended } from "@nuxt/test-utils/runtime";
import { PROBLEM_CODES } from "@neotamia/ntauth-contracts/problems";
import SignInPage from "~/pages/sign-in.vue";
import { toApiError } from "~/lib/api-error";
import { PROBLEM_MESSAGES, problemMessage } from "~/lib/messages";
import { hasSignedOAuthQuery, safeRedirect } from "~/lib/redirect";

describe("redirect helpers", () => {
  test("only same-origin relative paths are followed", () => {
    expect(safeRedirect("/orgs/1?tab=members")).toBe("/orgs/1?tab=members");
    for (const value of [
      "//evil.test",
      "/\\evil.test",
      "https://evil.test",
      "javascript:alert(1)",
      "/a\nb",
      undefined,
    ]) {
      expect(safeRedirect(value)).toBe("/account");
    }
  });

  test("detects a signed OAuth request", () => {
    expect(hasSignedOAuthQuery("client_id=ntscout&exp=1&sig=abc")).toBe(true);
    expect(hasSignedOAuthQuery("redirect=/account")).toBe(false);
  });
});

describe("error translation", () => {
  test("every problem code has a French message", () => {
    expect(Object.keys(PROBLEM_MESSAGES).toSorted()).toEqual([...PROBLEM_CODES].toSorted());
    expect(problemMessage("SOMETHING_NEW")).toContain("inattendue");
  });

  test("problems become typed errors with request ID and retry delay", () => {
    const error = toApiError(
      429,
      { code: "RATE_LIMITED", requestId: "89a26784-421d-4ad2-8072-3a926109de8e", retryAfterSeconds: 30 },
      new Headers()
    );
    expect(error).toMatchObject({ status: 429, code: "RATE_LIMITED", retryAfterSeconds: 30 });
    expect(toApiError(502, "<html>", new Headers({ "x-request-id": "r1", "retry-after": "5" }))).toMatchObject({
      code: "UNKNOWN_ERROR",
      requestId: "r1",
      retryAfterSeconds: 5,
    });
  });
});

describe("sign-in page", () => {
  test("shows one non-enumerating message on failure", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/auth/get-session")) return Response.json(null);
      return Response.json(
        { code: "INVALID_EMAIL_OR_PASSWORD", message: "Invalid email or password" },
        { status: 401 }
      );
    });
    vi.stubGlobal("fetch", fetchMock);
    const wrapper = await mountSuspended(SignInPage);
    await wrapper.get("#email").setValue("alice@example.test");
    await wrapper.get("#password").setValue("wrong-password-123");
    await wrapper.get("form").trigger("submit");
    await vi.waitFor(() => expect(wrapper.text()).toContain("Email ou mot de passe incorrect."));
    const call = fetchMock.mock.calls.find(([input]) => String(input).endsWith("/api/auth/sign-in/email"));
    expect(call).toBeDefined();
    expect(wrapper.get("label[for=email]").text()).toBe("Email");
    vi.unstubAllGlobals();
  });
});
