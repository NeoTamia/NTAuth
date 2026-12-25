// Spec 5.7: API client and global error handling (401, 428, step-up replay, typed problems).
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { mockNuxtImport } from "@nuxt/test-utils/runtime";
import { ApiError, toApiError } from "~/lib/api-error";
import { flush, inNuxt, useFakeFetch } from "./helpers";

const { navigateToMock } = vi.hoisted(() => ({ navigateToMock: vi.fn() }));
mockNuxtImport("navigateTo", () => navigateToMock);

function api() {
  return inNuxt(() => ({ ...useApi(), stepUp: useStepUp() }));
}

async function rejection(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (failure) {
    expect(failure).toBeInstanceOf(ApiError);
    return failure as ApiError;
  }
  throw new Error("expected a rejection");
}

describe("useApi().call", () => {
  let env: ReturnType<typeof useFakeFetch>;
  beforeEach(() => navigateToMock.mockReset());
  afterEach(() => env.restore());

  test("turns a problem into a typed ApiError with request ID and retry delay", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-alice" });
    env.fake.fail({ method: "GET", path: "/api/v1/me", status: 429, code: "RATE_LIMITED", retryAfterSeconds: 30 });
    const { v1, call } = api();
    const error = await rejection(call(() => v1.me.get()));
    expect(error).toMatchObject({ status: 429, code: "RATE_LIMITED", retryAfterSeconds: 30 });
    expect(error.requestId).toMatch(/^[0-9a-f-]{36}$/);
  });

  test("keeps the field issues of a 422", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-alice" });
    const { v1, call } = api();
    const error = await rejection(call(() => v1.me.patch({ name: "   " })));
    expect(error.code).toBe("VALIDATION_ERROR");
    expect(error.issues[0]).toMatchObject({ path: "/name" });
  });

  test("returns the decoded body on success, dates included", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-alice" });
    const { v1, call } = api();
    const me = await call(() => v1.me.get());
    expect(me.email).toBe("alice@acme.test");
    expect(me.memberships.length).toBeGreaterThan(0);
  });

  test("a network failure becomes NETWORK_ERROR", async () => {
    env = useFakeFetch();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Promise.reject(new TypeError("Failed to fetch")))
    );
    const { v1, call } = api();
    const error = await rejection(call(() => v1.me.get()));
    expect(error).toMatchObject({ status: 0, code: "NETWORK_ERROR" });
  });

  test("401 sends to the sign-in page with a relative redirect", async () => {
    env = useFakeFetch();
    const { v1, call } = api();
    const error = await rejection(call(() => v1.me.get()));
    expect(error.code).toBe("AUTHENTICATION_REQUIRED");
    expect(navigateToMock).toHaveBeenCalledWith(expect.stringMatching(/^\/sign-in\?redirect=%2F/));
  });

  test("428 sends to MFA enrollment with a return path", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-pending" });
    const { v1, call } = api();
    const error = await rejection(call(() => v1.users.get()));
    expect(error.code).toBe("MFA_ENROLLMENT_REQUIRED");
    expect(navigateToMock).toHaveBeenCalledWith(expect.stringMatching(/^\/account\/security\/mfa\?redirect=%2F/));
  });

  test("403 MFA_CHALLENGE_REQUIRED opens the step-up, then replays the call once", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-camille" });
    const { v1, call, stepUp } = api();
    const pending = call(() => v1.users.get());
    await vi.waitFor(() => expect(stepUp.open.value).toBe(true));
    env.fake.elevate("u-camille");
    stepUp.settle(true, new Date(Date.now() + 600_000));
    const page = await pending;
    expect(page.items.length).toBeGreaterThan(0);
    expect(env.calls.filter(entry => entry.path === "/api/v1/users")).toHaveLength(2);
  });

  test("the replay happens only once: a second 403 is thrown", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-camille" });
    const { v1, call, stepUp } = api();
    const pending = rejection(call(() => v1.users.get()));
    await vi.waitFor(() => expect(stepUp.open.value).toBe(true));
    stepUp.settle(true);
    const error = await pending;
    expect(error.code).toBe("MFA_CHALLENGE_REQUIRED");
    await flush();
    expect(stepUp.open.value).toBe(false);
    expect(env.calls.filter(entry => entry.path === "/api/v1/users")).toHaveLength(2);
  });

  test("concurrent 403 MFA_CHALLENGE_REQUIRED share one dialog and are all replayed", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-camille" });
    const { v1, call, stepUp } = api();
    const users = call(() => v1.users.get());
    const keys = call(() => v1.oauth["signing-keys"].get());
    await vi.waitFor(() => expect(env.calls.filter(entry => entry.path.startsWith("/api/v1/")).length).toBe(2));
    await vi.waitFor(() => expect(stepUp.open.value).toBe(true));
    env.fake.elevate("u-camille");
    stepUp.settle(true, new Date(Date.now() + 600_000));
    const [userPage, keyPage] = await Promise.all([users, keys]);
    expect(userPage.items.length).toBeGreaterThan(0);
    expect(keyPage.items.length).toBeGreaterThan(0);
  });

  test("cancelling the step-up throws without replay", async () => {
    env = useFakeFetch({ autoSessionUserId: "u-camille" });
    const { v1, call, stepUp } = api();
    const pending = rejection(call(() => v1.users.get()));
    await vi.waitFor(() => expect(stepUp.open.value).toBe(true));
    stepUp.settle(false);
    expect((await pending).code).toBe("MFA_CHALLENGE_REQUIRED");
    expect(env.calls.filter(entry => entry.path === "/api/v1/users")).toHaveLength(1);
  });
});

describe("useFormErrors", () => {
  test("maps issue paths to fields and focuses the first faulty field", async () => {
    const input = document.createElement("input");
    input.id = "new-password";
    document.body.append(input);
    const form = inNuxt(() => useFormErrors({ currentPassword: "current-password", newPassword: "new-password" }));
    const hasField = await form.apply(
      new ApiError({
        status: 422,
        code: "VALIDATION_ERROR",
        issues: [{ path: "/newPassword", code: "minLength", message: "x" }],
      })
    );
    expect(hasField).toBe(true);
    expect(form.errors.value).toEqual({ newPassword: "Trop court." });
    expect(form.general.value).toBe("Certains champs sont invalides.");
    expect(document.activeElement).toBe(input);
    input.remove();
  });
});

describe("toApiError", () => {
  test("keeps the provider code of a Better Auth body for dispatch only", () => {
    const error = toApiError(400, { code: "INVALID_SIGNATURE", message: "invalid signature" });
    expect(error).toMatchObject({ code: "UNKNOWN_ERROR", providerCode: "INVALID_SIGNATURE" });
    expect(toApiError(400, { error: "invalid_client" }).providerCode).toBe("invalid_client");
    expect(toApiError(403, { code: "FORBIDDEN", requestId: "r" }).providerCode).toBeUndefined();
  });
});

describe("policy documents through the Eden client", () => {
  test("date-like strings of a document survive Eden's date parsing", async () => {
    const env = useFakeFetch({ autoSessionUserId: "u-olivia" });
    const policy = env.fake.world.policies[0];
    if (policy) {
      policy.document = {
        version: "2026-01-01",
        statements: [
          {
            effect: "Allow",
            actions: ["ntscout:report:read"],
            resources: ["ntscout:report:*"],
            conditions: { StringEquals: { "user.name": "2026-03-04" } },
          },
        ],
      };
    }
    const { v1, call } = api();
    const result = await call(() => v1.policies({ policyId: policy?.id ?? "" }).get());
    expect(result.document.version).toBe("2026-01-01");
    expect(result.document.statements[0]?.conditions?.StringEquals?.["user.name"]).toBe("2026-03-04");
    expect(result.createdAt).toBeInstanceOf(Date);
    env.restore();
  });
});
