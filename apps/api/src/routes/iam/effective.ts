// Effective policies (spec 1.5, P7 step 8): Bearer access token of the service (L4 verifier), or
// the session for oneself; the admin view of a member stays a PostgreSQL read. Hot path (SEC-14):
// token verification, then the Redis generation cache or one resolution statement.
import {
  EffectivePoliciesQuerySchema,
  EffectivePoliciesSchema,
  MemberEffectivePoliciesParamsSchema,
  MemberEffectivePoliciesQuerySchema,
  MemberEffectivePoliciesSchema,
} from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import { resolveMemberEffectivePolicies } from "@neotamia/ntauth-database/repositories/iam";
import { audienceForService } from "@neotamia/permissions";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { bearerToken } from "../../auth/access-token";
import { routeAccess } from "../../http/guards";
import type { EffectivePolicyCache } from "../../iam/cache";
import { matchesIfNoneMatch } from "../../iam/etag";
import type { RouteDependencies } from "../dependencies";
import { problems } from "./support";

const INVALID_TOKEN_CHALLENGE = 'Bearer error="invalid_token"';

export function effectivePolicyRoutes(deps: RouteDependencies, cache: EffectivePolicyCache) {
  const { guards, db } = deps;

  /** Subject of a Bearer request, bound to the token's organization, service and audience. */
  async function bearerSubject(
    request: Request,
    query: { organization_id: string; service: string },
    headers: Record<string, string | number | string[]>
  ): Promise<string> {
    const token = bearerToken(request);
    try {
      if (!token) throw new DomainError("INVALID_TOKEN");
      const { claims } = await deps.accessTokenVerifier.verify(token);
      // Defence in depth on top of the verifier: the token must target this service's audience.
      const audience = audienceForService(claims.service);
      const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!audience || !audiences.includes(audience)) throw new DomainError("INVALID_TOKEN");
      // A token only reads the policies of its own organization and service (P7 negative cases).
      if (claims.organization_id !== query.organization_id || claims.service !== query.service) {
        headers["www-authenticate"] = 'Bearer error="insufficient_scope"';
        throw new DomainError("FORBIDDEN");
      }
      return claims.sub;
    } catch (error) {
      if (error instanceof DomainError && error.code === "INVALID_TOKEN") {
        headers["www-authenticate"] = INVALID_TOKEN_CHALLENGE;
      }
      throw error;
    }
  }

  return new Elysia({ name: "ntauth.routes.iam.effective" })
    .get(
      "/iam/effective-policies",
      {
        query: EffectivePoliciesQuerySchema,
        response: { 200: EffectivePoliciesSchema, 304: Type.Undefined(), ...problems },
        detail: routeAccess("Bearer"),
      },
      async ({ request, query, set, status }) => {
        // An Authorization header always means Bearer: never fall back to a session cookie.
        const bearer = request.headers.has("authorization");
        const userId = bearer
          ? await bearerSubject(request, query, set.headers)
          : (await guards.requireSession(request)).userId;
        const effective = await cache.get({ userId, organizationId: query.organization_id, service: query.service });
        if (!effective) {
          // Not an active member of an active organization, or inactive service. A token holder
          // learns "forbidden"; a session learns nothing about organizations it is not in (SEC-29).
          throw new DomainError(bearer ? "FORBIDDEN" : "NOT_FOUND");
        }
        set.headers["cache-control"] = "private, no-cache";
        set.headers.etag = effective.etag;
        if (matchesIfNoneMatch(request.headers.get("if-none-match"), effective.etag)) {
          return status(304, undefined);
        }
        return effective;
      }
    )
    .get(
      "/organizations/:orgId/members/:userId/effective-policies",
      {
        params: MemberEffectivePoliciesParamsSchema,
        query: MemberEffectivePoliciesQuerySchema,
        response: { 200: MemberEffectivePoliciesSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await guards.requireOrgRole(request, params.orgId, "admin");
        const view = await resolveMemberEffectivePolicies(db, {
          organizationId: params.orgId,
          userId: params.userId,
          service: query.service,
        });
        if (!view) throw new DomainError("NOT_FOUND");
        return view;
      }
    );
}
