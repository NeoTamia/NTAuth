// Organization groups and their members (spec 1.3, v1 `docs/iam/policy-attachments.md`).
import { and, asc, eq, gt, or, sql } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { user } from "../../schema/auth";
import { iamGroupMembers, iamGroups, iamPolicyAttachments } from "../../schema/iam";
import { assertActiveMember } from "./grants";
import { decodeCursor, mapUniqueViolation, toPage, uuidOrNil, type IamActor, type Page } from "./shared";

export interface GroupView {
  id: string;
  organizationId: string;
  name: string;
  memberCount: number;
  createdAt: Date;
  updatedAt: Date;
}

export interface GroupMemberView {
  userId: string;
  name: string;
  email: string;
  addedBy: string;
  addedAt: Date;
}

const memberCount = sql<number>`(select count(*)::int from iam_group_members gm where gm.group_id = ${iamGroups.id})`;

const groupColumns = {
  id: iamGroups.id,
  organizationId: iamGroups.organizationId,
  name: iamGroups.name,
  memberCount,
  createdAt: iamGroups.createdAt,
  updatedAt: iamGroups.updatedAt,
};

export async function listGroups(
  db: Executor,
  organizationId: string,
  query: { cursor?: string; limit?: number }
): Promise<Page<GroupView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 2);
  const rows = await db
    .select(groupColumns)
    .from(iamGroups)
    .where(
      and(
        eq(iamGroups.organizationId, organizationId),
        after
          ? or(
              gt(iamGroups.name, String(after[0])),
              and(eq(iamGroups.name, String(after[0])), gt(iamGroups.id, uuidOrNil(after[1])))
            )
          : undefined
      )
    )
    .orderBy(asc(iamGroups.name), asc(iamGroups.id))
    .limit(limit + 1);
  return toPage(
    rows,
    limit,
    row => row,
    row => [row.name, row.id]
  );
}

export async function getGroup(db: Executor, groupId: string): Promise<GroupView | null> {
  const [row] = await db.select(groupColumns).from(iamGroups).where(eq(iamGroups.id, groupId)).limit(1);
  return row ?? null;
}

/** Organization of a group, for the authorization check (SEC-29). */
export async function groupOrganization(db: Executor, groupId: string): Promise<string | null> {
  const [row] = await db
    .select({ organizationId: iamGroups.organizationId })
    .from(iamGroups)
    .where(eq(iamGroups.id, groupId))
    .limit(1);
  return row?.organizationId ?? null;
}

const GROUP_UNIQUE = { iam_groups_organization_name_unique: "GROUP_NAME_TAKEN" } as const;

export async function createGroup(
  tx: Transaction,
  actor: IamActor,
  organizationId: string,
  input: { name: string }
): Promise<GroupView> {
  const [row] = await mapUniqueViolation(
    () =>
      tx
        .insert(iamGroups)
        .values({ organizationId, name: input.name.trim(), createdByUserId: actor.userId })
        .returning({ id: iamGroups.id }),
    GROUP_UNIQUE
  );
  if (!row) throw new Error("Group insert returned no row");
  await recordAudit(tx, {
    action: "iam.group.created",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_group",
    resourceId: row.id,
    organizationId,
    metadata: { groupId: row.id },
  });
  const group = await getGroup(tx, row.id);
  if (!group) throw new Error("Group insert is not visible");
  return group;
}

export async function renameGroup(
  tx: Transaction,
  actor: IamActor,
  groupId: string,
  input: { name: string }
): Promise<GroupView> {
  const [row] = await mapUniqueViolation(
    () =>
      tx
        .update(iamGroups)
        .set({ name: input.name.trim(), updatedAt: new Date() })
        .where(eq(iamGroups.id, groupId))
        .returning({ organizationId: iamGroups.organizationId }),
    GROUP_UNIQUE
  );
  if (!row) throw new DomainError("NOT_FOUND");
  await recordAudit(tx, {
    action: "iam.group.updated",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_group",
    resourceId: groupId,
    organizationId: row.organizationId,
    metadata: { groupId },
  });
  const group = await getGroup(tx, groupId);
  if (!group) throw new Error("Group update is not visible");
  return group;
}

/**
 * Deletes a group, its memberships and every attachment row naming it (the composite foreign key
 * of attachments restricts the delete, and a detached row cannot outlive its principal). The audit
 * keeps the history: each attachment and detachment has its own event.
 */
export async function deleteGroup(
  tx: Transaction,
  actor: IamActor,
  groupId: string
): Promise<{ organizationId: string; detachedPolicies: number; removedMembers: number }> {
  const [group] = await tx.select().from(iamGroups).where(eq(iamGroups.id, groupId)).for("update");
  if (!group) throw new DomainError("NOT_FOUND");
  const attachments = await tx
    .delete(iamPolicyAttachments)
    .where(and(eq(iamPolicyAttachments.principalType, "group"), eq(iamPolicyAttachments.principalGroupId, groupId)))
    .returning({ detachedAt: iamPolicyAttachments.detachedAt });
  const members = await tx
    .delete(iamGroupMembers)
    .where(eq(iamGroupMembers.groupId, groupId))
    .returning({ userId: iamGroupMembers.userId });
  await tx.delete(iamGroups).where(eq(iamGroups.id, groupId));
  const detachedPolicies = attachments.filter(row => row.detachedAt === null).length;
  await recordAudit(tx, {
    action: "iam.group.deleted",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_group",
    resourceId: groupId,
    organizationId: group.organizationId,
    metadata: { groupId, detachedPolicies, removedMembers: members.length },
  });
  return { organizationId: group.organizationId, detachedPolicies, removedMembers: members.length };
}

export async function listGroupMembers(
  db: Executor,
  groupId: string,
  query: { cursor?: string; limit?: number }
): Promise<Page<GroupMemberView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 2);
  const rows = await db
    .select({
      userId: iamGroupMembers.userId,
      name: user.name,
      email: user.email,
      addedBy: iamGroupMembers.addedByUserId,
      addedAt: iamGroupMembers.createdAt,
    })
    .from(iamGroupMembers)
    .innerJoin(user, eq(user.id, iamGroupMembers.userId))
    .where(
      and(
        eq(iamGroupMembers.groupId, groupId),
        after
          ? or(
              gt(user.name, String(after[0])),
              and(eq(user.name, String(after[0])), gt(iamGroupMembers.userId, String(after[1])))
            )
          : undefined
      )
    )
    .orderBy(asc(user.name), asc(iamGroupMembers.userId))
    .limit(limit + 1);
  return toPage(
    rows,
    limit,
    row => row,
    row => [row.name, row.userId]
  );
}

async function groupMember(db: Executor, groupId: string, userId: string): Promise<GroupMemberView | null> {
  const [row] = await db
    .select({
      userId: iamGroupMembers.userId,
      name: user.name,
      email: user.email,
      addedBy: iamGroupMembers.addedByUserId,
      addedAt: iamGroupMembers.createdAt,
    })
    .from(iamGroupMembers)
    .innerJoin(user, eq(user.id, iamGroupMembers.userId))
    .where(and(eq(iamGroupMembers.groupId, groupId), eq(iamGroupMembers.userId, userId)))
    .limit(1);
  return row ?? null;
}

/** Idempotent: adding a current member succeeds again (audited as idempotent). */
export async function addGroupMember(
  tx: Transaction,
  actor: IamActor,
  groupId: string,
  userId: string
): Promise<{ organizationId: string; member: GroupMemberView; idempotent: boolean }> {
  const [group] = await tx.select().from(iamGroups).where(eq(iamGroups.id, groupId)).for("share");
  if (!group) throw new DomainError("NOT_FOUND");
  await assertActiveMember(tx, group.organizationId, userId);
  const inserted = await tx
    .insert(iamGroupMembers)
    .values({ groupId, organizationId: group.organizationId, userId, addedByUserId: actor.userId })
    .onConflictDoNothing()
    .returning({ userId: iamGroupMembers.userId });
  const idempotent = inserted.length === 0;
  await recordAudit(tx, {
    action: "iam.group.member_added",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_group",
    resourceId: groupId,
    organizationId: group.organizationId,
    metadata: { groupId, targetUserId: userId, idempotent },
  });
  const member = await groupMember(tx, groupId, userId);
  if (!member) throw new Error("Group member insert is not visible");
  return { organizationId: group.organizationId, member, idempotent };
}

/** Idempotent removal. */
export async function removeGroupMember(
  tx: Transaction,
  actor: IamActor,
  groupId: string,
  userId: string
): Promise<{ organizationId: string; idempotent: boolean }> {
  const [group] = await tx.select().from(iamGroups).where(eq(iamGroups.id, groupId)).for("share");
  if (!group) throw new DomainError("NOT_FOUND");
  const removed = await tx
    .delete(iamGroupMembers)
    .where(and(eq(iamGroupMembers.groupId, groupId), eq(iamGroupMembers.userId, userId)))
    .returning({ userId: iamGroupMembers.userId });
  const idempotent = removed.length === 0;
  await recordAudit(tx, {
    action: "iam.group.member_removed",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_group",
    resourceId: groupId,
    organizationId: group.organizationId,
    metadata: { groupId, targetUserId: userId, idempotent },
  });
  return { organizationId: group.organizationId, idempotent };
}
