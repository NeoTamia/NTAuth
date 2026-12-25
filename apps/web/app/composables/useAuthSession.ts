// Better Auth session endpoints (not part of the Eden types: /api/auth is a whitelisted mount).
import { ApiError, toApiError } from "~/lib/api-error";

export interface AuthSession {
  user: { id: string; email: string; name: string };
  session: { id: string; expiresAt: string };
}

export interface SignInResult {
  /** Better Auth continues an OAuth authorization: follow this URL (P7 step 2). */
  redirectTo: string | undefined;
}

async function authFetch<T>(path: string, init: { method?: "GET" | "POST"; body?: unknown } = {}): Promise<T> {
  const headers = import.meta.server ? useRequestHeaders(["cookie"]) : {};
  let response: Response;
  try {
    response = await fetch(new URL(`/api/auth${path}`, apiBaseUrl()), {
      method: init.method ?? "GET",
      credentials: "same-origin",
      headers: { ...headers, ...(init.body === undefined ? {} : { "content-type": "application/json" }) },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    });
  } catch {
    throw new ApiError({ status: 0, code: "NETWORK_ERROR" });
  }
  const text = await response.text();
  const body = text ? (JSON.parse(text) as unknown) : null;
  if (!response.ok) throw toApiError(response.status, body, response.headers);
  return body as T;
}

export function useAuthSession() {
  return {
    getSession: () => authFetch<AuthSession | null>("/get-session").catch(() => null),
    async signIn(input: { email: string; password: string; oauthQuery?: string }): Promise<SignInResult> {
      const body = await authFetch<{ redirect?: boolean; url?: string }>("/sign-in/email", {
        method: "POST",
        body: {
          email: input.email,
          password: input.password,
          ...(input.oauthQuery ? { oauth_query: input.oauthQuery } : {}),
        },
      });
      return { redirectTo: body?.redirect && typeof body.url === "string" ? body.url : undefined };
    },
    signOut: () => authFetch<unknown>("/sign-out", { method: "POST", body: {} }),
  };
}
