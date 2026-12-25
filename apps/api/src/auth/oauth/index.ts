// Lot L4: the Better Auth OAuth/OIDC plugins and the /api/auth paths they add (spec 6.3). Called by
// runtime.ts (frozen) without arguments; the database-backed hooks are bound later, when
// `oauthRoutes(deps)` composes the app (see context.ts).
import { oauthProvider } from "@better-auth/oauth-provider";
import { jwt, type Jwk } from "better-auth/plugins";
import type { AuthExtension } from "../better-auth";
import {
  OAUTH_GRANT_TYPES,
  OAUTH_LIFETIMES,
  OAUTH_PAGES,
  OAUTH_PREFIXES,
  OAUTH_RESOURCES,
  OAUTH_SUPPORTED_SCOPES,
  OAUTH_AUTH_PATHS,
  SIGNING_KEYS,
} from "./config";
import { currentAuthorizationRequest } from "./better-auth-internals";
import { OAuthBinding, registerBinding, repositoryDirectory, type MembershipDirectory } from "./context";
import { TOKEN_ENDPOINT_AUTH_METHODS } from "./discovery";
import { accessTokenClaims, consentOrganization, shouldSelectOrganization } from "./organization";
import { createProtocolPlugin } from "./protocol";
import { adminClientScope } from "./admin-scope";
import { notifySigningKeysChanged } from "./signing-key-events";

export interface OAuthExtensionOptions {
  /** L2/L3 lookups; the real repositories by default. */
  directory?: MembershipDirectory;
}

export function createOAuthExtension(options: OAuthExtensionOptions = {}): AuthExtension {
  const binding = new OAuthBinding(options.directory ?? repositoryDirectory);
  const protocol = createProtocolPlugin(binding);
  registerBinding(protocol, binding);

  const signing = jwt({
    jwks: {
      keyPairConfig: { alg: SIGNING_KEYS.alg },
      rotationInterval: SIGNING_KEYS.rotationIntervalSeconds,
      gracePeriod: SIGNING_KEYS.gracePeriodSeconds,
    },
    // Sessions are cookies; no JWT is handed to browsers on /get-session.
    disableSettingJwtHeader: true,
    adapter: {
      // Same row as the plugin's default adapter; only adds the cache invalidation (SEC-14).
      async createJwk(webKey, context) {
        const row = await context.context.adapter.create<Omit<Jwk, "id">, Jwk>({
          model: "jwks",
          data: { ...webKey, createdAt: new Date() },
        });
        notifySigningKeysChanged();
        return row;
      },
    },
  });

  const provider = oauthProvider({
    loginPage: OAUTH_PAGES.login,
    consentPage: OAUTH_PAGES.consent,
    scopes: OAUTH_SUPPORTED_SCOPES,
    // Every authorization is OIDC: tokens are then always JWTs for which the claims hook runs.
    requireOpenId: true,
    grantTypes: [...OAUTH_GRANT_TYPES],
    resources: OAUTH_RESOURCES,
    allowDynamicClientRegistration: false,
    allowUnauthenticatedClientRegistration: false,
    allowPublicClientPrelogin: false,
    ...OAUTH_LIFETIMES,
    storeTokens: "hashed",
    storeClientSecret: "hashed",
    prefix: OAUTH_PREFIXES,
    advertisedMetadata: {
      scopes_supported: OAUTH_SUPPORTED_SCOPES,
      token_endpoint_auth_methods_supported: [...TOKEN_ENDPOINT_AUTH_METHODS],
    },
    // Client and resource management only through /api/v1/oauth-clients (platform admin, audited).
    clientPrivileges: () => adminClientScope.active(),
    resourcePrivileges: () => adminClientScope.active(),
    generateClientId: () => adminClientScope.requestedClientId() ?? crypto.randomUUID(),
    postLogin: {
      page: OAUTH_PAGES.postLogin,
      shouldRedirect: async hook => {
        const redirect = await shouldSelectOrganization(binding.runtime, hook);
        binding.notify("shouldRedirect", {
          isContinuation: hook.isContinuation,
          redirect,
          requestHash: (await currentAuthorizationRequest())?.requestHash,
        });
        return redirect;
      },
      consentReferenceId: async hook => {
        const organizationId = await consentOrganization(binding.runtime, hook);
        binding.notify("consentReferenceId", {
          organizationId,
          requestHash: (await currentAuthorizationRequest())?.requestHash,
        });
        return organizationId;
      },
    },
    extensions: [
      {
        claims: {
          // Receives the authenticated client and the session, unlike `customAccessTokenClaims`.
          accessToken: async input => {
            const claims = await accessTokenClaims(binding.runtime, input);
            binding.notify("accessTokenClaims", { grantType: input.grantType, organizationId: claims.organization_id });
            return claims;
          },
        },
      },
    ],
    silenceWarnings: { oauthAuthServerConfig: true, openidConfig: true },
  });

  return { plugins: [signing, protocol, provider], authPaths: OAUTH_AUTH_PATHS };
}

export { oauthBindingOf, type MembershipDirectory, type OAuthRuntime } from "./context";
export { createNTAuthAccessTokenVerifier, type NTAuthAccessTokenVerifier } from "./verifier";
