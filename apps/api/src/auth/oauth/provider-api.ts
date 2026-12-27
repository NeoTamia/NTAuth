// The `auth.api` methods of `@better-auth/oauth-provider` that NTAuth calls server-side. `Auth` is
// typed from the core options only (plugins come from the extension as `BetterAuthPlugin[]`), so the
// plugin endpoints are not on its inferred type; this is the narrow, explicit view of them.
import type { Auth } from "../better-auth";

export interface OAuthProviderApi {
  oauth2Continue(input: {
    headers: Headers;
    body: { postLogin: true; oauth_query: string };
  }): Promise<{ redirect?: boolean; url?: string }>;
  adminCreateOAuthClient(input: {
    headers: Headers;
    body: Record<string, unknown>;
  }): Promise<{ client_id: string; client_secret?: string }>;
}

export function oauthProviderApi(auth: Auth): OAuthProviderApi {
  // The endpoints exist at runtime once createOAuthExtension() is mounted; see the comment above.
  return auth.api as unknown as OAuthProviderApi;
}
