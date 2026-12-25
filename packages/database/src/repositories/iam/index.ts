// Owned by lot L3. `hasActiveServiceGrant`, `revokeMemberIamState` and `IamInvalidation` are frozen
// by the socle (spec 6.5): L2 and L4 consume them. L3 replaces the bodies, never the signatures.
import type { Executor, Transaction } from "../../client";
import { NotImplementedError } from "../../errors";

/** Cache scopes whose effective policies must be recomputed after a change. */
export type IamInvalidationScope =
  | { kind: "scope"; organizationId: string; service: string }
  | { kind: "policy"; organizationId: string; service: string; policyId: string }
  | { kind: "group"; organizationId: string; groupId: string }
  | { kind: "member"; organizationId: string; userId: string };

/**
 * Publishes effective-policy invalidations (implemented by L3 in apps/api/src/iam/cache.ts with
 * Redis generations). Called inside the mutation's transaction or right after its commit, with retry.
 */
export interface IamInvalidation {
  invalidate(scopes: readonly IamInvalidationScope[]): Promise<void>;
}

export async function hasActiveServiceGrant(
  _db: Executor,
  _subject: { userId: string; organizationId: string; service: string }
): Promise<boolean> {
  throw new NotImplementedError("hasActiveServiceGrant (lot L3)");
}

/**
 * Revokes the member's grants, detaches their user attachments and removes them from groups of
 * the organization, in the caller's transaction (member removal, P5).
 */
export async function revokeMemberIamState(
  _tx: Transaction,
  _organizationId: string,
  _userId: string
): Promise<{ revokedGrants: number; detachedPolicies: number; removedFromGroups: number }> {
  throw new NotImplementedError("revokeMemberIamState (lot L3)");
}
