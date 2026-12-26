// Better Auth endpoints (not part of the Eden types: /api/auth is a whitelisted mount with its own
// error format, `{ code, message }`). Every response body is decoded here, never shown as is.
import { ApiError, toApiError } from "~/lib/api-error";

export interface AuthSession {
  user: { id: string; email: string; name: string };
  session: { id: string; expiresAt: string };
}

export interface AuthSessionEntry {
  id: string;
  token: string;
  userAgent: string | null;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
}

export interface SignInResult {
  /** Better Auth continues an OAuth authorization: follow this URL (P7 step 2). */
  redirectTo: string | undefined;
}

interface RedirectBody {
  redirect?: boolean;
  url?: string;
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
  let body: unknown = null;
  try {
    body = text ? (JSON.parse(text) as unknown) : null;
  } catch {
    body = null;
  }
  if (!response.ok) throw toApiError(response.status, body, response.headers);
  return body as T;
}

function redirectOf(body: RedirectBody | null): string | undefined {
  return body?.redirect && typeof body.url === "string" ? body.url : undefined;
}

export function useAuthSession() {
  return {
    getSession: () => authFetch<AuthSession | null>("/get-session").catch(() => null),
    async signIn(input: { email: string; password: string; oauthQuery?: string }): Promise<SignInResult> {
      const body = await authFetch<RedirectBody>("/sign-in/email", {
        method: "POST",
        body: {
          email: input.email,
          password: input.password,
          ...(input.oauthQuery ? { oauth_query: input.oauthQuery } : {}),
        },
      });
      return { redirectTo: redirectOf(body) };
    },
    signOut: () => authFetch<unknown>("/sign-out", { method: "POST", body: {} }),
    listSessions: () => authFetch<AuthSessionEntry[]>("/list-sessions"),
    revokeSession: (token: string) => authFetch<unknown>("/revoke-session", { method: "POST", body: { token } }),
    revokeOtherSessions: () => authFetch<unknown>("/revoke-other-sessions", { method: "POST", body: {} }),
    /**
     * Accepts or denies the signed authorization request. Denying also serves the "no eligible
     * organization" state: Better Auth answers with the client's registered redirect URI carrying
     * `error=access_denied`, so the page never builds a client URL itself.
     */
    async consent(input: { accept: boolean; oauthQuery: string }): Promise<string> {
      const body = await authFetch<RedirectBody>("/oauth2/consent", {
        method: "POST",
        body: { accept: input.accept, oauth_query: input.oauthQuery },
      });
      const url = redirectOf(body);
      if (!url) throw new ApiError({ status: 502, code: "UNKNOWN_ERROR" });
      return url;
    },
  };
}
