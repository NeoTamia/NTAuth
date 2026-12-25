// Lot L4 routes (spec 1.5, 5.2): the public client card, the organization step of the OAuth flow,
// the user's own consents (NTAUTH-138), client and signing key administration, and the root
// discovery documents. Building this plugin
// binds the OAuth extension of `deps.auth` to the runtime (see auth/oauth/context.ts).
import {
  AuthorizationContextRequestSchema,
  AuthorizationContextSchema,
  CreateOAuthClientSchema,
  CreatedOAuthClientSchema,
  CursorQuerySchema,
  OAuthClientPageSchema,
  OAuthClientParamsSchema,
  OAuthClientSchema,
  OAuthClientSecretSchema,
  OAuthConsentPageSchema,
  OAuthConsentParamsSchema,
  OAuthContinuationSchema,
  OrganizationSelectionSchema,
  PublicOAuthClientSchema,
  RotateSigningKeySchema,
  RotatedSigningKeySchema,
  SigningKeyPageSchema,
  UpdateOAuthClientSchema,
  type AuthorizationContext,
  type OAuthScope,
} from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import {
  findAuthorizationContext,
  findOAuthClient,
  listOAuthClients,
  organizationSummary,
} from "@neotamia/ntauth-database/repositories/oauth";
import { OAUTH_SCOPE_CATALOG, isOAuthScope } from "@neotamia/permissions";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { oauthBindingOf, type OAuthRuntime } from "../../auth/oauth";
import { oauthProviderApi } from "../../auth/oauth/provider-api";
import { verifySignedAuthorizationRequest, type AuthorizationRequest } from "../../auth/oauth/better-auth-internals";
import {
  createClient,
  requireClient,
  rotateClientSecret,
  toClientContract,
  updateClient,
} from "../../auth/oauth/clients";
import { listConsents, revokeConsent } from "../../auth/oauth/consents";
import { eligibleOrganizations, isEligible, selectOrganization } from "../../auth/oauth/organization";
import { listSigningKeys, rotateSigningKey } from "../../auth/oauth/signing-keys";
import { routeAccess } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";

const OAUTH_QUERY_INVALID = {
  issues: [{ path: "/oauthQuery", code: "oauth_query", message: "The authorization request is invalid or expired" }],
};

function scopesOf(request: AuthorizationRequest): AuthorizationContext["scopes"] {
  return request.scopes
    .filter((scope): scope is OAuthScope => isOAuthScope(scope))
    .map(scope => ({ scope, description: OAUTH_SCOPE_CATALOG[scope].description }));
}

/** Where the browser goes next: an NTAuth page, or a registered redirect URI of the client. */
function continuation(url: unknown, redirectUris: readonly string[]): string {
  if (typeof url !== "string") throw new Error("Better Auth returned no continuation URL");
  if (url.startsWith("/") && !url.startsWith("//")) return url;
  const target = URL.parse(url);
  const registered = redirectUris.some(uri => {
    const allowed = URL.parse(uri);
    return target && allowed && target.origin === allowed.origin && target.pathname === allowed.pathname;
  });
  if (!target || !registered) throw new Error("Better Auth returned an unexpected continuation URL");
  return url;
}

export function oauthRoutes(deps: RouteDependencies) {
  const binding = oauthBindingOf(deps.auth);
  const runtime: OAuthRuntime | undefined = binding?.bind({
    db: deps.db,
    auth: deps.auth,
    clock: deps.clock,
    logger: deps.logger,
    redis: deps.redis,
    authBaseUrl: deps.authBaseUrl,
    publicOrigin: deps.publicOrigin,
  });

  function oauth(): OAuthRuntime {
    if (!runtime) throw new Error("The OAuth extension is not mounted in Better Auth");
    return runtime;
  }

  /** Signed request of the page, with a live client that serves a service. */
  async function authorizationRequest(oauthQuery: string) {
    const request = await verifySignedAuthorizationRequest(deps.auth, oauthQuery);
    if (!request) throw new DomainError("VALIDATION_ERROR", OAUTH_QUERY_INVALID);
    const client = await findOAuthClient(deps.db, request.clientId);
    if (!client || client.disabled || !client.service) throw new DomainError("NOT_FOUND");
    return { request, client, service: client.service };
  }

  const v1 = new Elysia({ name: "ntauth.routes.oauth.v1", prefix: "/api/v1" })
    .get(
      "/oauth/clients/:clientId/public",
      { params: OAuthClientParamsSchema, response: { 200: PublicOAuthClientSchema }, detail: routeAccess("Public") },
      async ({ params }) => {
        const client = await findOAuthClient(deps.db, params.clientId);
        if (!client || client.disabled) throw new DomainError("NOT_FOUND");
        return { clientId: client.clientId, name: client.name ?? client.clientId, uri: client.uri, icon: client.icon };
      }
    )
    .post(
      "/oauth/authorization-context",
      {
        body: AuthorizationContextRequestSchema,
        response: { 200: AuthorizationContextSchema },
        // Reads what the consent page shows: nothing changes, so nothing is audited.
        detail: { ...routeAccess("Session"), "x-ntauth-audit": "none" },
      },
      async ({ body, request }) => {
        const actor = await deps.guards.requireSession(request);
        const { request: authorization, client, service } = await authorizationRequest(body.oauthQuery);
        const organizations = await eligibleOrganizations(oauth(), actor.userId, service);
        const hint = authorization.organizationHint;
        const context = await findAuthorizationContext(
          deps.db,
          { sessionId: actor.sessionId, clientId: client.clientId, requestHash: authorization.requestHash },
          deps.clock.now()
        );
        const selected =
          context && context.userId === actor.userId
            ? await organizationSummary(deps.db, context.organizationId)
            : null;
        return {
          client: {
            clientId: client.clientId,
            name: client.name ?? client.clientId,
            uri: client.uri,
            icon: client.icon,
          },
          scopes: scopesOf(authorization),
          organizations: organizations.map(({ id, name, slug, role }) => ({ id, name, slug, role })),
          preselectedOrganizationId: hint && organizations.some(entry => entry.id === hint) ? hint : null,
          selectedOrganization: selected,
        };
      }
    )
    .post(
      "/oauth/organization-selection",
      { body: OrganizationSelectionSchema, response: { 200: OAuthContinuationSchema }, detail: routeAccess("Session") },
      async ({ body, request }) => {
        const actor = await deps.guards.requireSession(request);
        const { request: authorization, client, service } = await authorizationRequest(body.oauthQuery);
        const requestId = requestIdOf(request);
        const subject = { userId: actor.userId, organizationId: body.organizationId, service };
        if (!(await isEligible(oauth(), subject))) {
          throw new DomainError("ORGANIZATION_CONTEXT_INVALID");
        }
        await selectOrganization(oauth(), {
          userId: actor.userId,
          sessionId: actor.sessionId,
          request: authorization,
          organizationId: body.organizationId,
          requestId,
        });
        const next = await oauthProviderApi(deps.auth).oauth2Continue({
          headers: request.headers,
          body: { postLogin: true, oauth_query: body.oauthQuery },
        });
        return { redirectTo: continuation(next.url, client.redirectUris) };
      }
    )
    .get(
      "/me/oauth-consents",
      { response: { 200: OAuthConsentPageSchema }, detail: routeAccess("Session") },
      async ({ request }) => {
        const actor = await deps.guards.requireSession(request);
        return { items: await listConsents(oauth(), actor.userId), nextCursor: null };
      }
    )
    .delete(
      "/me/oauth-consents/:consentId",
      { params: OAuthConsentParamsSchema, response: { 204: Type.Undefined() }, detail: routeAccess("Session") },
      async ({ params, request, status }) => {
        const actor = await deps.guards.requireSession(request);
        await revokeConsent(oauth(), {
          userId: actor.userId,
          consentId: params.consentId,
          requestId: requestIdOf(request),
        });
        return status(204, undefined);
      }
    )
    .get(
      "/oauth-clients",
      { query: CursorQuerySchema, response: { 200: OAuthClientPageSchema }, detail: routeAccess("PA") },
      async ({ query, request }) => {
        await deps.guards.requirePlatformAdmin(request);
        const page = await listOAuthClients(deps.db, {
          limit: query.limit ?? 50,
          ...(query.cursor ? { cursor: query.cursor } : {}),
        });
        return { items: page.items.map(toClientContract), nextCursor: page.nextCursor };
      }
    )
    .post(
      "/oauth-clients",
      { body: CreateOAuthClientSchema, response: { 201: CreatedOAuthClientSchema }, detail: routeAccess("PA") },
      async ({ body, request, set }) => {
        const actor = await deps.guards.requirePlatformAdmin(request);
        const created = await createClient(oauth(), request, actor.userId, requestIdOf(request), body);
        set.status = 201;
        return created;
      }
    )
    .get(
      "/oauth-clients/:clientId",
      { params: OAuthClientParamsSchema, response: { 200: OAuthClientSchema }, detail: routeAccess("PA") },
      async ({ params, request }) => {
        await deps.guards.requirePlatformAdmin(request);
        return toClientContract(await requireClient(oauth(), params.clientId));
      }
    )
    .patch(
      "/oauth-clients/:clientId",
      {
        params: OAuthClientParamsSchema,
        body: UpdateOAuthClientSchema,
        response: { 200: OAuthClientSchema },
        detail: routeAccess("PA"),
      },
      async ({ params, body, request }) => {
        const actor = await deps.guards.requirePlatformAdmin(request);
        return updateClient(oauth(), actor.userId, requestIdOf(request), params.clientId, body);
      }
    )
    .post(
      "/oauth-clients/:clientId/secret/rotate",
      { params: OAuthClientParamsSchema, response: { 200: OAuthClientSecretSchema }, detail: routeAccess("PA") },
      async ({ params, request }) => {
        const actor = await deps.guards.requirePlatformAdmin(request);
        return rotateClientSecret(oauth(), actor.userId, requestIdOf(request), params.clientId);
      }
    )
    .get(
      "/oauth/signing-keys",
      { response: { 200: SigningKeyPageSchema }, detail: routeAccess("PA") },
      async ({ request }) => {
        await deps.guards.requirePlatformAdmin(request);
        return { items: await listSigningKeys(oauth()), nextCursor: null };
      }
    )
    .post(
      "/oauth/signing-keys/rotate",
      { body: RotateSigningKeySchema, response: { 200: RotatedSigningKeySchema }, detail: routeAccess("PA") },
      async ({ body, request }) => {
        const actor = await deps.guards.requirePlatformAdmin(request);
        return rotateSigningKey(oauth(), {
          actorUserId: actor.userId,
          requestId: requestIdOf(request),
          reason: body.reason,
        });
      }
    );

  // Root discovery (OIDC compatibility and RFC 8414 path insertion), served by the same filtered
  // and cached handler as /api/auth/.well-known/openid-configuration (auth/oauth/protocol.ts).
  return new Elysia({ name: "ntauth.routes.oauth" })
    .get(
      "/.well-known/openid-configuration",
      { detail: { summary: "OpenID Provider metadata (root compatibility)", ...routeAccess("Public") } },
      ({ request }) => deps.auth.handler(request)
    )
    .get(
      "/.well-known/oauth-authorization-server/api/auth",
      { detail: { summary: "OAuth authorization server metadata (RFC 8414)", ...routeAccess("Public") } },
      ({ request }) => deps.auth.handler(request)
    )
    .use(v1);
}
