// Organization members (P5): list, role and status changes, removal. Rules of spec 1.3 (SEC-12).
import type { MembershipStatus, OrganizationRole, UserStatus } from "@neotamia/ntauth-contracts";
import { and, asc, eq, ilike, or, sql, type SQL } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Database, Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { revokeMemberIamState as revokeMemberIamStateOfL3, type IamInvalidationScope } from "../iam";
import { user } from "../../schema/auth";
import { organizationMembers, organizations } from "../../schema/organizations";
import { withTransaction } from "../../transaction";
import {
  assertAnotherActiveOwner,
  assertMayManageRole,
  assertNotSelf,
  authorityOf,
  lockOrganization,
  type OrganizationActor,
} from "./access";
import {
  auditDenials,
  containsPattern,
  decodeCursor,
  isUuid,
  pageLimit,
  revokeOrganizationTokens,
  toPage,
  type Page,
  type PageInput,
} from "./shared";

export interface MemberRecord {
  organizationId: string;
  organizationName: string;
  userId: string;
  email: string;
  name: string;
  role: OrganizationRole;
  status: MembershipStatus;
  userStatus: UserStatus;
  joinedAt: Date;
  updatedAt: Date;
}

export const memberColumns = {
  organizationId: organizationMembers.organizationId,
  organizationName: organizations.name,
  userId: organizationMembers.userId,
  email: user.email,
  name: user.name,
  role: organizationMembers.role,
  status: organizationMembers.status,
  userStatus: user.status,
  joinedAt: organizationMembers.createdAt,
  updatedAt: organizationMembers.updatedAt,
};

export interface MemberListInput extends PageInput {
  role?: OrganizationRole | undefined;
  status?: MembershipStatus | undefined;
  query?: string | undefined;
}

export async function listMembers(
  db: Executor,
  organizationId: string,
  input: MemberListInput = {}
): Promise<Page<MemberRecord>> {
  const limit = pageLimit(input);
  const cursor = decodeCursor(input.cursor, 2);
  const filters: (SQL | undefined)[] = [
    eq(organizationMembers.organizationId, organizationId),
    input.role ? eq(organizationMembers.role, input.role) : undefined,
    input.status ? eq(organizationMembers.status, input.status) : undefined,
    input.query
      ? or(ilike(user.name, containsPattern(input.query)), ilike(user.email, containsPattern(input.query)))
      : undefined,
    cursor ? sql`("user"."name", "user"."id") > (${cursor[0]}, ${cursor[1]})` : undefined,
  ];
  const rows = await db
    .select(memberColumns)
    .from(organizationMembers)
    .innerJoin(user, eq(user.id, organizationMembers.userId))
    .innerJoin(organizations, eq(organizations.id, organizationMembers.organizationId))
    .where(and(...filters))
    .orderBy(asc(user.name), asc(user.id))
    .limit(limit + 1);
  return toPage(rows, limit, row => [row.name, row.userId]);
}

export async function getMember(db: Executor, organizationId: string, userId: string): Promise<MemberRecord | null> {
  if (!isUuid(organizationId)) return null;
  const [row] = await db
    .select(memberColumns)
    .from(organizationMembers)
    .innerJoin(user, eq(user.id, organizationMembers.userId))
    .innerJoin(organizations, eq(organizations.id, organizationMembers.organizationId))
    .where(and(eq(organizationMembers.organizationId, organizationId), eq(organizationMembers.userId, userId)));
  return row ?? null;
}

async function lockMember(tx: Transaction, organizationId: string, userId: string) {
  const rows = await tx.execute<{ role: OrganizationRole; status: MembershipStatus; user_status: UserStatus }>(sql`
    select m.role, m.status, u.status as user_status
    from organization_members m join "user" u on u.id = m.user_id
    where m.organization_id = ${organizationId} and m.user_id = ${userId}
    for update of m
  `);
  return rows[0];
}

/** Whether the member counts toward "at least one active owner". */
function isEffectiveOwner(member: {
  role: OrganizationRole;
  status: MembershipStatus;
  user_status: UserStatus;
}): boolean {
  return member.role === "owner" && member.status === "active" && member.user_status === "active";
}

export interface MemberMutationResult<T> {
  result: T;
  /** Effective policies to recompute once the transaction committed. */
  invalidations: IamInvalidationScope[];
}

/**
 * Changes a member's role or status (`active` or `suspended`). A suspended member keeps their
 * sessions but gets no token and no effective policy for this organization (P5, SEC-24).
 */
export async function updateMember(
  db: Database,
  input: {
    actor: OrganizationActor;
    organizationId: string;
    userId: string;
    role?: OrganizationRole | undefined;
    status?: "active" | "suspended" | undefined;
  }
): Promise<MemberMutationResult<MemberRecord>> {
  const both = input.role !== undefined && input.status !== undefined;
  const action = both ? "member.updated" : input.role !== undefined ? "member.role_changed" : "member.status_changed";
  return auditDenials(
    db,
    {
      action,
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "organization_member",
      resourceId: input.userId,
      organizationId: input.organizationId,
      metadata: { targetUserId: input.userId },
    },
    () =>
      withTransaction(db, async tx => {
        const organization = await lockOrganization(tx, input.organizationId);
        const authority = await authorityOf(tx, organization, input.actor);
        const member = await lockMember(tx, organization.id, input.userId);
        if (!member || member.status === "removed") throw new DomainError("NOT_FOUND");
        assertNotSelf(input.actor, input.userId);
        assertMayManageRole(authority, member.role, input.role);

        const role = input.role ?? member.role;
        const status = input.status ?? member.status;
        const roleChanged = role !== member.role;
        const statusChanged = status !== member.status;
        if (!roleChanged && !statusChanged) {
          return { result: await requireMember(tx, organization.id, input.userId), invalidations: [] };
        }
        if (isEffectiveOwner(member) && (role !== "owner" || status !== "active")) {
          await assertAnotherActiveOwner(tx, organization.id, input.userId);
        }
        await tx
          .update(organizationMembers)
          .set({ role, status })
          .where(
            and(eq(organizationMembers.organizationId, organization.id), eq(organizationMembers.userId, input.userId))
          );
        if (status === "suspended") await revokeOrganizationTokens(tx, organization.id, input.userId);

        const event = {
          outcome: "success" as const,
          actor: { type: "user" as const, userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "organization_member",
          resourceId: input.userId,
          organizationId: organization.id,
        };
        if (roleChanged && statusChanged) {
          await recordAudit(tx, {
            ...event,
            action: "member.updated",
            metadata: {
              targetUserId: input.userId,
              fromRole: member.role,
              toRole: role,
              fromStatus: member.status,
              toStatus: status,
            },
          });
        } else if (roleChanged) {
          await recordAudit(tx, {
            ...event,
            action: "member.role_changed",
            metadata: { targetUserId: input.userId, from: member.role, to: role },
          });
        } else {
          await recordAudit(tx, {
            ...event,
            action: "member.status_changed",
            metadata: { targetUserId: input.userId, from: member.status, to: status },
          });
        }
        return {
          result: await requireMember(tx, organization.id, input.userId),
          invalidations: [{ kind: "member", organizationId: organization.id, userId: input.userId }],
        };
      })
  );
}

async function requireMember(db: Executor, organizationId: string, userId: string): Promise<MemberRecord> {
  const row = await getMember(db, organizationId, userId);
  if (!row) throw new DomainError("NOT_FOUND");
  return row;
}

export type MemberIamRevoker = typeof revokeMemberIamStateOfL3;

/**
 * Removes a member (status `removed`, the row stays for the audit and the foreign keys): grants
 * revoked, user attachments detached and group memberships dropped by lot L3's
 * `revokeMemberIamState`, OAuth tokens of the organization revoked, all in one transaction (P5).
 * Removing an already removed member changes nothing (`removed: false`).
 */
export async function removeMember(
  db: Database,
  input: { actor: OrganizationActor; organizationId: string; userId: string },
  options: { revokeMemberIamState?: MemberIamRevoker } = {}
): Promise<MemberMutationResult<{ removed: boolean }>> {
  const revokeIam = options.revokeMemberIamState ?? revokeMemberIamStateOfL3;
  return auditDenials(
    db,
    {
      action: "member.removed",
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "organization_member",
      resourceId: input.userId,
      organizationId: input.organizationId,
      metadata: { targetUserId: input.userId },
    },
    () =>
      withTransaction(db, async tx => {
        const organization = await lockOrganization(tx, input.organizationId);
        const authority = await authorityOf(tx, organization, input.actor);
        const member = await lockMember(tx, organization.id, input.userId);
        if (!member) throw new DomainError("NOT_FOUND");
        if (member.status === "removed") return { result: { removed: false }, invalidations: [] };
        assertNotSelf(input.actor, input.userId);
        assertMayManageRole(authority, member.role);
        if (isEffectiveOwner(member)) await assertAnotherActiveOwner(tx, organization.id, input.userId);

        await tx
          .update(organizationMembers)
          .set({ status: "removed" })
          .where(
            and(eq(organizationMembers.organizationId, organization.id), eq(organizationMembers.userId, input.userId))
          );
        const iam = await revokeIam(tx, organization.id, input.userId, { actorUserId: input.actor.userId });
        await revokeOrganizationTokens(tx, organization.id, input.userId);
        await recordAudit(tx, {
          action: "member.removed",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "organization_member",
          resourceId: input.userId,
          organizationId: organization.id,
          metadata: { targetUserId: input.userId, ...iam },
        });
        return {
          result: { removed: true },
          invalidations: [{ kind: "member", organizationId: organization.id, userId: input.userId }],
        };
      })
  );
}
