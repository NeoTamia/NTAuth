// Owned by lot L4: Better Auth OAuth plugins (jwt ES256, oauthProvider), the extra /api/auth paths
// and the real AccessTokenVerifier. Until then the socle exposes no OAuth endpoint at all.
import type { AuthExtension } from "../better-auth";

export function createOAuthExtension(): AuthExtension {
  return { plugins: [], authPaths: [] };
}
