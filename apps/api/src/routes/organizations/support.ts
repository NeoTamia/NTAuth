// Helpers shared by the L2 route plugins (organizations, users, audit).
import type { IamInvalidationScope } from "@neotamia/ntauth-database/repositories/iam";
import type { OrganizationActor } from "@neotamia/ntauth-database/repositories/organizations";
import type { OrganizationAccess, SessionActor } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";

const INVALIDATION_ATTEMPTS = 3;

/**
 * Publishes effective-policy invalidations after the mutation committed (spec 6.3): publishing
 * before the commit would let a concurrent reader cache the old state under the new generation.
 * Retried; a final failure is logged, and the cache entries still expire on their own (lot L3).
 */
export async function publishInvalidations(
  deps: RouteDependencies,
  scopes: readonly IamInvalidationScope[]
): Promise<void> {
  if (scopes.length === 0) return;
  for (let attempt = 1; attempt <= INVALIDATION_ATTEMPTS; attempt += 1) {
    try {
      // oxlint-disable-next-line eslint/no-await-in-loop -- retries are sequential by design.
      await deps.iamInvalidation.invalidate(scopes);
      return;
    } catch (error) {
      if (attempt === INVALIDATION_ATTEMPTS) {
        deps.logger.error("iam.invalidation_failed", {
          scopes: scopes.length,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      }
    }
  }
}

/**
 * Actor of an organization mutation. Platform powers only count with a live MFA elevation (SEC-26),
 * even when the administrator reached the route through their own membership.
 */
export function organizationActor(
  deps: RouteDependencies,
  request: Request,
  access: OrganizationAccess
): OrganizationActor & { name: string } {
  return {
    userId: access.actor.userId,
    name: access.actor.name,
    requestId: requestIdOf(request),
    platformAdmin: access.actor.platformAdmin && deps.guards.isElevated(access.actor),
  };
}

export function requestActor(request: Request, actor: SessionActor): { userId: string; requestId: string } {
  return { userId: actor.userId, requestId: requestIdOf(request) };
}
