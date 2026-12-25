// Owned by lot L3. `hasActiveServiceGrant`, `revokeMemberIamState` and `IamInvalidation` are frozen
// by the socle (spec 6.5): L2 and L4 consume them. L3 replaces the bodies, never the signatures.
import { sql } from "drizzle-orm";
import type { Executor, Transaction } from "../../client";

/** Cache scopes whose effective policies must be recomputed after a change. */
export type IamInvalidationScope =
  | { kind: "scope"; organizationId: string; service: string }
  | { kind: "policy"; organizationId: string; service: string; policyId: string }
  | { kind: "group"; organizationId: string; groupId: string }
  | { kind: "member"; organizationId: string; userId: string };

/**
 * Publishes effective-policy invalidations (implemented by L3 in apps/api/src/iam/cache.ts with
 * Redis generations). Call it right after the mutation's commit: published inside the transaction,
 * a concurrent read could cache the pre-commit state under the new generation until the cache TTL
 * expires. It never throws: a failed publication is retried, then logged, and the TTL bounds it.
 */
export interface IamInvalidation {
  invalidate(scopes: readonly IamInvalidationScope[]): Promise<void>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * True only when the user may enter the service for this organization right now: an active grant,
 * an active service, an active membership, an active organization and an active user, read in one
 * statement. Stricter than the grant row alone on purpose: a caller that forgets one of the other
 * checks still never issues a token for a suspended member (spec 1.3, SEC-22, SEC-24).
 */
export async function hasActiveServiceGrant(
  db: Executor,
  subject: { userId: string; organizationId: string; service: string }
): Promise<boolean> {
  if (!UUID.test(subject.organizationId)) return false;
  const rows = await db.execute<{ granted: boolean }>(sql`
    select exists(
      select 1
      from service_grants g
      join services s on s.key = g.service and s.status = 'active'
      join organization_members m on m.organization_id = g.organization_id and m.user_id = g.user_id
        and m.status = 'active'
      join organizations o on o.id = g.organization_id and o.status = 'active'
      join "user" u on u.id = g.user_id and u.status = 'active'
      where g.organization_id = ${subject.organizationId}::uuid and g.user_id = ${subject.userId}
        and g.service = ${subject.service} and g.status = 'active'
    ) as granted
  `);
  return rows[0]?.granted === true;
}

/**
 * Revokes the member's grants, detaches their user attachments and removes them from groups of
 * the organization, in the caller's transaction (member removal, P5).
 *
 * `options.actorUserId` (addition, the three frozen parameters are unchanged) records who revoked
 * and detached; the schema requires one. Without it the removed member is recorded, which keeps
 * the rows valid but says less: L2 should pass the acting administrator. The caller publishes
 * `{ kind: "member" }` through `IamInvalidation` after its commit.
 */
export async function revokeMemberIamState(
  tx: Transaction,
  organizationId: string,
  userId: string,
  options: { actorUserId?: string; now?: Date } = {}
): Promise<{ revokedGrants: number; detachedPolicies: number; removedFromGroups: number }> {
  if (!UUID.test(organizationId)) return { revokedGrants: 0, detachedPolicies: 0, removedFromGroups: 0 };
  const actor = options.actorUserId ?? userId;
  const now = options.now ?? new Date();
  const grants = await tx.execute<{ id: string }>(sql`
    update service_grants
    set status = 'revoked', revoked_at = ${now}, revoked_by_user_id = ${actor}, updated_at = ${now}
    where organization_id = ${organizationId}::uuid and user_id = ${userId} and status <> 'revoked'
    returning id
  `);
  const attachments = await tx.execute<{ id: string }>(sql`
    update iam_policy_attachments
    set detached_at = ${now}, detached_by_user_id = ${actor}
    where organization_id = ${organizationId}::uuid and principal_type = 'user'
      and principal_user_id = ${userId} and detached_at is null
    returning id
  `);
  const groups = await tx.execute<{ group_id: string }>(sql`
    delete from iam_group_members
    where organization_id = ${organizationId}::uuid and user_id = ${userId}
    returning group_id
  `);
  return { revokedGrants: grants.length, detachedPolicies: attachments.length, removedFromGroups: groups.length };
}

export * from "./attachments";
export * from "./effective";
export * from "./grants";
export * from "./groups";
export * from "./policies";
export * from "./services";
export {
  canonicalJson,
  decodeCursor,
  encodeCursor,
  hashPolicyDocument,
  sha256Hex,
  type IamActor,
  type Page,
} from "./shared";
