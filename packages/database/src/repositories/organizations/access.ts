// Fine organization rules of spec 1.3 (SEC-12), evaluated inside the mutation's transaction after
// the organization row is locked: every member mutation of one organization is serialized, so two
// concurrent demotions cannot both see "another owner remains".
import { sql } from "drizzle-orm";
import type { OrganizationRole, OrganizationStatus } from "@neotamia/ntauth-contracts";
import type { Transaction } from "../../client";
import { DomainError } from "../../errors";
import type { RequestActor } from "./shared";

export interface OrganizationActor extends RequestActor {
  /** Elevated platform administrator: acts as an owner everywhere, suspended organizations included. */
  platformAdmin: boolean;
}

/** What the actor may do in the organization: `owner` also manages owners (D1). */
export type Authority = "owner" | "admin";

export interface LockedOrganization {
  id: string;
  name: string;
  slug: string;
  status: OrganizationStatus;
}

export async function lockOrganization(tx: Transaction, organizationId: string): Promise<LockedOrganization> {
  const rows = await tx.execute<LockedOrganization>(sql`
    select id, name, slug, status from organizations where id = ${organizationId} for update
  `);
  const row = rows[0];
  if (!row) throw new DomainError("NOT_FOUND");
  return row;
}

/**
 * Re-reads the actor's role under the organization lock: a guard checked it before the
 * transaction, and a concurrent demotion must not leave a stale authority in force.
 */
export async function authorityOf(
  tx: Transaction,
  organization: LockedOrganization,
  actor: OrganizationActor
): Promise<Authority> {
  if (actor.platformAdmin) return "owner";
  const rows = await tx.execute<{ role: OrganizationRole }>(sql`
    select role from organization_members
    where organization_id = ${organization.id} and user_id = ${actor.userId} and status = 'active'
  `);
  const role = rows[0]?.role;
  if (role !== "owner" && role !== "admin") throw new DomainError("FORBIDDEN");
  // A suspended organization is read-only for its own administrators (spec 5.4).
  if (organization.status !== "active") {
    throw new DomainError("FORBIDDEN", { detail: "The organization is suspended" });
  }
  return role;
}

/** Only an owner creates, changes or removes an owner, or makes someone an owner (D1, F12). */
export function assertMayManageRole(authority: Authority, ...roles: (OrganizationRole | undefined)[]): void {
  if (authority !== "owner" && roles.includes("owner")) {
    throw new DomainError("FORBIDDEN", { detail: "Only an owner can manage owners" });
  }
}

export function assertNotSelf(actor: RequestActor, targetUserId: string): void {
  if (actor.userId === targetUserId) throw new DomainError("SELF_MODIFICATION_FORBIDDEN");
}

/**
 * The organization keeps at least one owner whose membership and account are both active. Called
 * when `targetUserId` is about to stop being one.
 */
export async function assertAnotherActiveOwner(
  tx: Transaction,
  organizationId: string,
  targetUserId: string
): Promise<void> {
  const rows = await tx.execute<{ remaining: number }>(sql`
    select count(*)::int as remaining
    from organization_members m join "user" u on u.id = m.user_id
    where m.organization_id = ${organizationId} and m.role = 'owner' and m.status = 'active'
      and u.status = 'active' and m.user_id <> ${targetUserId}
  `);
  if ((rows[0]?.remaining ?? 0) < 1) throw new DomainError("LAST_OWNER_REQUIRED");
}
