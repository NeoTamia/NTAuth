// Owned by lot L4. Add an action here before recording it; keys outside the list are dropped.
import type { AuditActionMap } from "./types";

export const OAUTH_AUDIT_ACTIONS = {
  "oauth.authorize": ["error", "prompt"],
  "oauth.organization_selected": [],
  "oauth.consent.granted": ["scopes"],
  "oauth.consent.denied": [],
  "oauth.consent.revoked": ["revokedRefreshFamilies", "revokedAccessTokens"],
  "oauth.token.issued": ["grantType", "scopes"],
  "oauth.token.refreshed": ["scopes"],
  "oauth.token.denied": ["grantType", "error"],
  "oauth.refresh.replay_detected": ["revokedTokens"],
  "oauth.token.revoked": ["tokenType"],
  "oauth.logout": ["redirected"],
  "oauth.client.created": ["type", "redirectUriCount"],
  "oauth.client.updated": ["fields", "disabled", "revokedRefreshTokens"],
  "oauth.client.secret_rotated": [],
  "oauth.signing_key.rotated": ["reason", "previousKid", "currentKid", "withdrawnKeys"],
} as const satisfies AuditActionMap;
