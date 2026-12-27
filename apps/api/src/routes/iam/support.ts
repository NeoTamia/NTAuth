// Shared plumbing of the IAM routes: problem response schemas, the audit of refused attempts
// (SEC-27) and the mutation pattern (authorize, one transaction with its audit, then invalidate).
import { ApiProblemSchema } from "@neotamia/ntauth-contracts";
import {
  DomainError,
  markDenialAudited,
  recordAudit,
  withTransaction,
  type AuditAction,
  type Executor,
  type Transaction,
} from "@neotamia/ntauth-database";
import { sql } from "drizzle-orm";
import type { IamActor, IamInvalidationScope } from "@neotamia/ntauth-database/repositories/iam";
import type { OrganizationAccess, SessionActor } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";

/** Problems an IAM route may answer, for validation-free documentation of the error paths. */
export const problems = {
  400: ApiProblemSchema,
  401: ApiProblemSchema,
  403: ApiProblemSchema,
  404: ApiProblemSchema,
  409: ApiProblemSchema,
  422: ApiProblemSchema,
  428: ApiProblemSchema,
} as const;

/** Authorization refusals recorded as `denied` (a missing session has no actor to record). */
const DENIED_CODES = new Set(["FORBIDDEN", "NOT_FOUND", "MFA_CHALLENGE_REQUIRED", "MFA_ENROLLMENT_REQUIRED"]);

export interface DeniedTarget {
  action: AuditAction;
  resourceType: string;
  resourceId?: string | null;
  organizationId?: string | null;
  service?: string | null;
}

/**
 * Runs an authorization check; when it refuses an authenticated user, records a `denied` event
 * (outside any transaction, so it survives the refusal) and rethrows. The audit write is best
 * effort: it never turns a 403 into a 500.
 */
export async function authorizeAudited<T>(
  deps: RouteDependencies,
  request: Request,
  target: DeniedTarget,
  check: () => Promise<T>
): Promise<T> {
  try {
    return await check();
  } catch (error) {
    if (error instanceof DomainError && DENIED_CODES.has(error.code)) {
      const actor = await deps.guards.requireSession(request).catch(() => null);
      if (actor) {
        await recordAudit(deps.db, {
          action: target.action,
          outcome: "denied",
          actor: { type: "user", userId: actor.userId },
          requestId: requestIdOf(request),
          resourceType: target.resourceType,
          resourceId: target.resourceId ?? null,
          organizationId: target.organizationId ?? null,
          service: target.service ?? null,
          metadata: { errorCode: error.code },
        }).catch(() => deps.logger.warn("iam.audit.denied_failed", { requestId: requestIdOf(request) }));
        markDenialAudited(error);
      }
    }
    throw error;
  }
}

export function actorOf(request: Request, actor: SessionActor | OrganizationAccess): IamActor {
  const userId = "actor" in actor ? actor.actor.userId : actor.userId;
  return { userId, requestId: requestIdOf(request) };
}

/**
 * One mutation: its writes and its audit commit together, then the cache invalidation is
 * published after the commit (a publication inside the transaction could let a concurrent read
 * cache the old state under the new generation).
 */
export async function mutate<T>(
  deps: RouteDependencies,
  work: (tx: Transaction) => Promise<T>,
  invalidations: (result: T) => readonly IamInvalidationScope[] | Promise<readonly IamInvalidationScope[]> = () => []
): Promise<T> {
  const result = await withTransaction(deps.db, work);
  const scopes = await invalidations(result);
  if (scopes.length > 0) await deps.iamInvalidation.invalidate(scopes);
  return result;
}

/**
 * A mutation of one organization's IAM by its own administrators (V2-07): the organization must
 * still be active when the transaction runs. `FOR SHARE` makes a suspension in flight wait for this
 * transaction, or this transaction see the committed suspension. Elevated platform administrators
 * may change a suspended organization (spec 5.4).
 */
export async function mutateInOrganization<T>(
  deps: RouteDependencies,
  access: OrganizationAccess,
  work: (tx: Transaction) => Promise<T>,
  invalidations?: (result: T) => readonly IamInvalidationScope[] | Promise<readonly IamInvalidationScope[]>
): Promise<T> {
  return mutate(
    deps,
    async tx => {
      if (access.via === "membership") await assertOrganizationActive(tx, access.organizationId, "share");
      return work(tx);
    },
    invalidations
  );
}

async function assertOrganizationActive(db: Executor, organizationId: string, lock?: "share"): Promise<void> {
  const rows = await db.execute<{ status: string }>(
    lock
      ? sql`select status from organizations where id = ${organizationId} for share`
      : sql`select status from organizations where id = ${organizationId}`
  );
  // A suspended organization is read-only for its own administrators (spec 5.4, docs/v2/l2.md).
  if (rows[0]?.status !== "active") throw new DomainError("FORBIDDEN", { detail: "The organization is suspended" });
}

/** Looks a resource up for its organization; unknown resources answer 404 before any role check. */
export async function scopeOrNotFound<T>(lookup: Promise<T | null>): Promise<T> {
  const scope = await lookup;
  if (scope === null) throw new DomainError("NOT_FOUND");
  return scope;
}

/**
 * `Org:admin` for a mutation (owner, admin or elevated platform administrator), refusals audited on
 * `target`. The organization's own administrators are refused while it is suspended (V2-07); pair
 * with `mutateInOrganization`, which checks it again inside the transaction.
 */
export function requireOrgAdmin(
  deps: RouteDependencies,
  request: Request,
  organizationId: string,
  target: Omit<DeniedTarget, "organizationId">
): Promise<OrganizationAccess> {
  return authorizeAudited(deps, request, { ...target, organizationId }, async () => {
    const access = await deps.guards.requireOrgRole(request, organizationId, "admin");
    if (access.via === "membership") await assertOrganizationActive(deps.db, organizationId);
    return access;
  });
}
