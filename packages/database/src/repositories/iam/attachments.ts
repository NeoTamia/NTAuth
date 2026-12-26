// Policy attachments to a user, a group or a role of the policy's organization (spec 1.3). The
// organization and the service always come from the policy, never from the client.
import { and, eq, isNull, sql } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { iamGroups, iamPolicies, iamPolicyAttachments } from "../../schema/iam";
import type { OrganizationRole } from "@neotamia/ntauth-contracts";
import { assertActiveMember } from "./grants";
import { decodeCursor, mapUniqueViolation, toPage, uuidOrNil, type IamActor, type Page } from "./shared";

export type PrincipalInput =
  { type: "user"; userId: string } | { type: "group"; groupId: string } | { type: "role"; role: OrganizationRole };

export interface AttachmentView {
  id: string;
  policyId: string;
  principal: PrincipalInput;
  principalLabel: string;
  createdBy: string;
  createdAt: Date;
}

interface AttachmentRow {
  id: string;
  policy_id: string;
  principal_type: "user" | "group" | "role";
  principal_user_id: string | null;
  principal_group_id: string | null;
  principal_role: OrganizationRole | null;
  label: string | null;
  created_by_user_id: string;
  created_at: Date | string;
}

function toAttachment(row: AttachmentRow): AttachmentView {
  const principal: PrincipalInput =
    row.principal_type === "user"
      ? { type: "user", userId: row.principal_user_id ?? "" }
      : row.principal_type === "group"
        ? { type: "group", groupId: row.principal_group_id ?? "" }
        : { type: "role", role: row.principal_role ?? "member" };
  return {
    id: row.id,
    policyId: row.policy_id,
    principal,
    principalLabel: (row.label ?? (principal.type === "role" ? principal.role : "")).slice(0, 320),
    createdBy: row.created_by_user_id,
    createdAt: new Date(row.created_at),
  };
}

const labelledAttachment = (where: ReturnType<typeof sql>) => sql`
  select a.id, a.policy_id, a.principal_type, a.principal_user_id, a.principal_group_id, a.principal_role,
    case a.principal_type
      when 'user' then coalesce(nullif(btrim(u.name), ''), u.email)
      when 'group' then g.name
      else a.principal_role
    end as label,
    a.created_by_user_id, a.created_at
  from iam_policy_attachments a
  left join "user" u on u.id = a.principal_user_id
  left join iam_groups g on g.id = a.principal_group_id and g.organization_id = a.organization_id
  where ${where}
`;

/** Active attachments, oldest first. */
export async function listAttachments(
  db: Executor,
  policyId: string,
  query: { cursor?: string; limit?: number }
): Promise<Page<AttachmentView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 1);
  const rows = await db.execute<AttachmentRow>(sql`
    ${labelledAttachment(
      sql`a.policy_id = ${policyId}::uuid and a.detached_at is null ${
        after
          ? sql`and (a.created_at, a.id) > (select created_at, id from iam_policy_attachments where id = ${uuidOrNil(after[0])}::uuid)`
          : sql``
      }`
    )}
    order by a.created_at, a.id
    limit ${limit + 1}
  `);
  return toPage(rows, limit, toAttachment, row => [row.id]);
}

async function getAttachment(db: Executor, attachmentId: string): Promise<AttachmentView | null> {
  const rows = await db.execute<AttachmentRow>(labelledAttachment(sql`a.id = ${attachmentId}::uuid`));
  return rows[0] ? toAttachment(rows[0]) : null;
}

/** Organization, service and policy of an attachment, for the authorization check (SEC-29). */
export async function attachmentScope(
  db: Executor,
  attachmentId: string
): Promise<{ organizationId: string; service: string; policyId: string } | null> {
  const [row] = await db
    .select({
      organizationId: iamPolicyAttachments.organizationId,
      service: iamPolicies.service,
      policyId: iamPolicyAttachments.policyId,
    })
    .from(iamPolicyAttachments)
    .innerJoin(iamPolicies, eq(iamPolicies.id, iamPolicyAttachments.policyId))
    .where(eq(iamPolicyAttachments.id, attachmentId))
    .limit(1);
  return row ?? null;
}

const ATTACHMENT_UNIQUE = {
  iam_policy_attachments_user_active_unique: "ATTACHMENT_EXISTS",
  iam_policy_attachments_group_active_unique: "ATTACHMENT_EXISTS",
  iam_policy_attachments_role_active_unique: "ATTACHMENT_EXISTS",
} as const;

export async function createAttachment(
  tx: Transaction,
  actor: IamActor,
  policyId: string,
  principal: PrincipalInput
): Promise<AttachmentView> {
  const [policy] = await tx.select().from(iamPolicies).where(eq(iamPolicies.id, policyId)).for("share");
  if (!policy) throw new DomainError("NOT_FOUND");
  if (principal.type === "user") {
    await assertActiveMember(tx, policy.organizationId, principal.userId);
  } else if (principal.type === "group") {
    const [group] = await tx
      .select({ id: iamGroups.id })
      .from(iamGroups)
      .where(and(eq(iamGroups.id, principal.groupId), eq(iamGroups.organizationId, policy.organizationId)));
    if (!group) throw new DomainError("PRINCIPAL_INVALID", { detail: "The group is not in this organization" });
  }
  const [row] = await mapUniqueViolation(
    () =>
      tx
        .insert(iamPolicyAttachments)
        .values({
          policyId,
          organizationId: policy.organizationId,
          principalType: principal.type,
          principalUserId: principal.type === "user" ? principal.userId : null,
          principalGroupId: principal.type === "group" ? principal.groupId : null,
          principalRole: principal.type === "role" ? principal.role : null,
          createdByUserId: actor.userId,
        })
        .returning({ id: iamPolicyAttachments.id }),
    ATTACHMENT_UNIQUE
  );
  if (!row) throw new Error("Attachment insert returned no row");
  await recordAudit(tx, {
    action: "iam.policy.attached",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_attachment",
    resourceId: row.id,
    organizationId: policy.organizationId,
    service: policy.service,
    metadata: {
      policyId,
      attachmentId: row.id,
      principalType: principal.type,
      targetUserId: principal.type === "user" ? principal.userId : undefined,
      groupId: principal.type === "group" ? principal.groupId : undefined,
      role: principal.type === "role" ? principal.role : undefined,
    },
  });
  const attachment = await getAttachment(tx, row.id);
  if (!attachment) throw new Error("Attachment insert is not visible");
  return attachment;
}

/** Detaches without erasing history; detaching again succeeds and is audited as idempotent. */
export async function detachAttachment(
  tx: Transaction,
  actor: IamActor,
  attachmentId: string
): Promise<{ organizationId: string; service: string; policyId: string; idempotent: boolean }> {
  const [current] = await tx
    .select({
      organizationId: iamPolicyAttachments.organizationId,
      policyId: iamPolicyAttachments.policyId,
      principalType: iamPolicyAttachments.principalType,
      detachedAt: iamPolicyAttachments.detachedAt,
      service: iamPolicies.service,
    })
    .from(iamPolicyAttachments)
    .innerJoin(iamPolicies, eq(iamPolicies.id, iamPolicyAttachments.policyId))
    .where(eq(iamPolicyAttachments.id, attachmentId))
    .for("update", { of: iamPolicyAttachments });
  if (!current) throw new DomainError("NOT_FOUND");
  const idempotent = current.detachedAt !== null;
  if (!idempotent) {
    await tx
      .update(iamPolicyAttachments)
      .set({ detachedAt: new Date(), detachedByUserId: actor.userId })
      .where(and(eq(iamPolicyAttachments.id, attachmentId), isNull(iamPolicyAttachments.detachedAt)));
  }
  await recordAudit(tx, {
    action: "iam.policy.detached",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_attachment",
    resourceId: attachmentId,
    organizationId: current.organizationId,
    service: current.service,
    metadata: { policyId: current.policyId, attachmentId, principalType: current.principalType, idempotent },
  });
  return {
    organizationId: current.organizationId,
    service: current.service,
    policyId: current.policyId,
    idempotent,
  };
}
