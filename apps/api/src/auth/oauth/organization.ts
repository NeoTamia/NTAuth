// Organization binding of OAuth grants (P7 steps 3 to 7, SEC-22, decisions D9 and D10). The
// organization of a code or a refresh family only ever comes from `oauth_authorization_contexts`,
// written after a server-side eligibility check, and is checked again at every issuance.
import {
  findAuthorizationContext,
  findOAuthClient,
  hasConsent,
  saveAuthorizationContext,
  userStatus,
} from "@neotamia/ntauth-database/repositories/oauth";
import { hasActiveServiceGrant } from "@neotamia/ntauth-database/repositories/iam";
import {
  getActiveMembership,
  listEligibleOrganizations,
  type EligibleOrganization,
} from "@neotamia/ntauth-database/repositories/organizations";
import { audienceForService } from "@neotamia/permissions";
import type { OAuthClaimExtensionInput } from "@better-auth/oauth-provider";
import { APIError } from "better-auth";
import { recordOAuthEvent } from "./audit";
import { currentAuthorizationRequest, type AuthorizationRequest } from "./better-auth-internals";
import { AUTHORIZATION_CONTEXT_TTL_SECONDS, serviceAccessScope } from "./config";
import type { OAuthRuntime } from "./context";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Same answer whatever the cause (spec 3.3, NTAUTH-64): the refusal reason stays server-side. */
function accessDenied(): APIError {
  return new APIError("FORBIDDEN", { error: "access_denied", error_description: "access denied" });
}

function invalidGrant(): APIError {
  return new APIError("BAD_REQUEST", { error: "invalid_grant", error_description: "invalid grant" });
}

export async function serviceOfClient(runtime: OAuthRuntime, clientId: string): Promise<string | null> {
  return (await findOAuthClient(runtime.db, clientId))?.service ?? null;
}

/** Active membership in an active organization plus an active grant for the service. */
export async function isEligible(
  runtime: OAuthRuntime,
  subject: { userId: string; organizationId: string; service: string }
): Promise<boolean> {
  if (!UUID.test(subject.organizationId)) return false;
  const membership = await getActiveMembership(runtime.db, subject.userId, subject.organizationId);
  if (!membership) return false;
  return hasActiveServiceGrant(runtime.db, subject);
}

/** Organizations the user may pick for this request, sorted by the L2 lookup (name, then ID). */
export async function eligibleOrganizations(
  runtime: OAuthRuntime,
  userId: string,
  service: string
): Promise<EligibleOrganization[]> {
  return listEligibleOrganizations(runtime.db, userId, service);
}

export async function selectOrganization(
  runtime: OAuthRuntime,
  input: {
    userId: string;
    sessionId: string;
    request: AuthorizationRequest;
    organizationId: string;
    requestId?: string;
  }
) {
  const now = runtime.clock.now();
  const context = await saveAuthorizationContext(runtime.db, {
    sessionId: input.sessionId,
    userId: input.userId,
    clientId: input.request.clientId,
    requestHash: input.request.requestHash,
    organizationId: input.organizationId,
    expiresAt: new Date(now.getTime() + AUTHORIZATION_CONTEXT_TTL_SECONDS * 1000),
  });
  await recordOAuthEvent(runtime, {
    action: "oauth.organization_selected",
    outcome: "success",
    actor: { type: "user", userId: input.userId },
    resourceType: "oauth_authorization",
    resourceId: context.id,
    organizationId: input.organizationId,
    service: await serviceOfClient(runtime, input.request.clientId),
    ...(input.requestId ? { requestId: input.requestId } : {}),
  });
  return context;
}

/**
 * `postLogin.shouldRedirect`: `true` sends the browser to /select-organization. The continuation flag
 * is never trusted; only a stored context that is still eligible lets the authorization go on. With a
 * single eligible organization (and no conflicting hint) the choice is made here (D10).
 */
export async function shouldSelectOrganization(
  runtime: OAuthRuntime,
  hook: { user: { id: string }; session: { id: string } }
): Promise<boolean> {
  const request = await currentAuthorizationRequest();
  if (!request) return true;
  const service = await serviceOfClient(runtime, request.clientId);
  if (!service) return true;
  const context = await findAuthorizationContext(
    runtime.db,
    { sessionId: hook.session.id, clientId: request.clientId, requestHash: request.requestHash },
    runtime.clock.now()
  );
  if (
    context &&
    context.userId === hook.user.id &&
    (await isEligible(runtime, { userId: hook.user.id, organizationId: context.organizationId, service }))
  ) {
    return false;
  }
  const eligible = await eligibleOrganizations(runtime, hook.user.id, service);
  const only = eligible.length === 1 ? eligible[0] : undefined;
  if (only && (!request.organizationHint || request.organizationHint === only.id)) {
    await selectOrganization(runtime, {
      userId: hook.user.id,
      sessionId: hook.session.id,
      request,
      organizationId: only.id,
    });
    return false;
  }
  return true;
}

/**
 * `postLogin.consentReferenceId`: the organization of the stored context for this exact request and
 * session. Never a client parameter: without a context the authorization is refused.
 */
export async function consentOrganization(
  runtime: OAuthRuntime,
  hook: { user?: { id: string }; session?: { id: string } }
): Promise<string> {
  const request = await currentAuthorizationRequest();
  if (!request || !hook.session || !hook.user) throw accessDenied();
  const context = await findAuthorizationContext(
    runtime.db,
    { sessionId: hook.session.id, clientId: request.clientId, requestHash: request.requestHash },
    runtime.clock.now()
  );
  if (!context || context.userId !== hook.user.id) throw accessDenied();
  return context.organizationId;
}

/**
 * Claims of every access token, checked again at each code exchange and each refresh (SEC-19,
 * SEC-22, SEC-24): live session unless `offline_access` was granted, active user, the client's
 * service audience and access scope, then membership, organization and grant, and the consent of
 * a client that asks for one (revoked by its user, NTAUTH-138). Any failure is `invalid_grant`.
 */
export async function accessTokenClaims(
  runtime: OAuthRuntime,
  input: Pick<
    OAuthClaimExtensionInput,
    "user" | "client" | "grantType" | "referenceId" | "sessionId" | "resources" | "scopes"
  >
): Promise<{ organization_id: string; service: string }> {
  const { user, client, grantType, referenceId, sessionId } = input;
  if (!user || (grantType !== "authorization_code" && grantType !== "refresh_token")) throw invalidGrant();
  // Standard OIDC: only an offline_access refresh family outlives its session (sign-out, session
  // revocation or expiry). Better Auth already ends the session-bound ones; this keeps it closed.
  if (!sessionId && !input.scopes.includes("offline_access")) throw invalidGrant();
  const service = typeof client.referenceId === "string" ? client.referenceId : null;
  const audience = service ? audienceForService(service) : undefined;
  if (!service || !audience) throw invalidGrant();
  if (!(input.resources ?? []).includes(audience)) {
    throw new APIError("BAD_REQUEST", { error: "invalid_target", error_description: "requested resource invalid" });
  }
  if (!input.scopes.includes(serviceAccessScope(service))) throw invalidGrant();
  if (!referenceId || !UUID.test(referenceId)) throw invalidGrant();
  if ((await userStatus(runtime.db, user.id)) !== "active") throw invalidGrant();
  if (!(await isEligible(runtime, { userId: user.id, organizationId: referenceId, service }))) throw invalidGrant();
  // A code issued before its consent was revoked is not exchanged afterwards (the families are revoked).
  if (
    client.skipConsent !== true &&
    !(await hasConsent(runtime.db, { userId: user.id, clientId: client.clientId, organizationId: referenceId }))
  ) {
    throw invalidGrant();
  }
  return { organization_id: referenceId, service };
}
