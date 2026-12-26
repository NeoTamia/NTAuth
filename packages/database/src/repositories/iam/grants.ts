// Service grants: coarse right of a member to enter a service for one organization (spec 1.3,
// v1 `docs/iam/service-grants.md`). `inactive` is reversible, `revoked` is terminal and idempotent.
import { and, desc, eq, sql } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { user } from "../../schema/auth";
import { serviceGrants, services } from "../../schema/iam";
import { organizationMembers } from "../../schema/organizations";
import { decodeCursor, mapUniqueViolation, toPage, uuidOrNil, type IamActor, type Page } from "./shared";

export type ServiceGrantStatus = "active" | "inactive" | "revoked";

export interface ServiceGrantView {
  id: string;
  organizationId: string;
  service: string;
  user: { userId: string; name: string; email: string };
  status: ServiceGrantStatus;
  createdBy: string;
  createdAt: Date;
  revokedAt: Date | null;
}

const grantColumns = {
  id: serviceGrants.id,
  organizationId: serviceGrants.organizationId,
  service: serviceGrants.service,
  userId: serviceGrants.userId,
  userName: user.name,
  userEmail: user.email,
  status: serviceGrants.status,
  createdBy: serviceGrants.createdByUserId,
  createdAt: serviceGrants.createdAt,
  revokedAt: serviceGrants.revokedAt,
};

type GrantRow = {
  id: string;
  organizationId: string;
  service: string;
  userId: string;
  userName: string;
  userEmail: string;
  status: ServiceGrantStatus;
  createdBy: string;
  createdAt: Date;
  revokedAt: Date | null;
};

function toGrant(row: GrantRow): ServiceGrantView {
  return {
    id: row.id,
    organizationId: row.organizationId,
    service: row.service,
    user: { userId: row.userId, name: row.userName, email: row.userEmail },
    status: row.status,
    createdBy: row.createdBy,
    createdAt: row.createdAt,
    revokedAt: row.revokedAt,
  };
}

export async function listServiceGrants(
  db: Executor,
  organizationId: string,
  query: { service?: string; status?: ServiceGrantStatus; userId?: string; cursor?: string; limit?: number }
): Promise<Page<ServiceGrantView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 1);
  const rows = await db
    .select(grantColumns)
    .from(serviceGrants)
    .innerJoin(user, eq(user.id, serviceGrants.userId))
    .where(
      and(
        eq(serviceGrants.organizationId, organizationId),
        query.service ? eq(serviceGrants.service, query.service) : undefined,
        query.status ? eq(serviceGrants.status, query.status) : undefined,
        query.userId ? eq(serviceGrants.userId, query.userId) : undefined,
        // Row comparison against the stored timestamp: a cursor never loses microseconds.
        after
          ? sql`(${serviceGrants.createdAt}, ${serviceGrants.id}) < (select created_at, id from service_grants where id = ${uuidOrNil(after[0])})`
          : undefined
      )
    )
    .orderBy(desc(serviceGrants.createdAt), desc(serviceGrants.id))
    .limit(limit + 1);
  return toPage(rows, limit, toGrant, row => [row.id]);
}

async function getGrant(db: Executor, grantId: string): Promise<ServiceGrantView | null> {
  const [row] = await db
    .select(grantColumns)
    .from(serviceGrants)
    .innerJoin(user, eq(user.id, serviceGrants.userId))
    .where(eq(serviceGrants.id, grantId))
    .limit(1);
  return row ? toGrant(row) : null;
}

/** Organization of a grant, for the authorization check that precedes any access (SEC-29). */
export async function serviceGrantScope(
  db: Executor,
  grantId: string
): Promise<{ organizationId: string; service: string; userId: string } | null> {
  const [row] = await db
    .select({
      organizationId: serviceGrants.organizationId,
      service: serviceGrants.service,
      userId: serviceGrants.userId,
    })
    .from(serviceGrants)
    .where(eq(serviceGrants.id, grantId))
    .limit(1);
  return row ?? null;
}

/** The target must be an active member: the composite foreign key only proves a membership row. */
export async function assertActiveMember(db: Executor, organizationId: string, userId: string): Promise<void> {
  const [row] = await db
    .select({ userId: organizationMembers.userId })
    .from(organizationMembers)
    .innerJoin(user, and(eq(user.id, organizationMembers.userId), eq(user.status, "active")))
    .where(
      and(
        eq(organizationMembers.organizationId, organizationId),
        eq(organizationMembers.userId, userId),
        eq(organizationMembers.status, "active")
      )
    )
    .limit(1);
  if (!row) throw new DomainError("PRINCIPAL_INVALID", { detail: "The user is not an active member" });
}

export async function assertActiveService(db: Executor, service: string): Promise<void> {
  const [row] = await db
    .select({ key: services.key })
    .from(services)
    .where(and(eq(services.key, service), eq(services.status, "active")))
    .limit(1);
  if (!row) throw new DomainError("NOT_FOUND", { detail: "Unknown or inactive service" });
}

export async function createServiceGrant(
  tx: Transaction,
  actor: IamActor,
  organizationId: string,
  input: { service: string; userId: string }
): Promise<ServiceGrantView> {
  await assertActiveService(tx, input.service);
  await assertActiveMember(tx, organizationId, input.userId);
  const [row] = await mapUniqueViolation(
    () =>
      tx
        .insert(serviceGrants)
        .values({ organizationId, service: input.service, userId: input.userId, createdByUserId: actor.userId })
        .returning({ id: serviceGrants.id }),
    { service_grants_current_unique: "SERVICE_GRANT_EXISTS" }
  );
  if (!row) throw new Error("Grant insert returned no row");
  await recordAudit(tx, {
    action: "service_grant.created",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "service_grant",
    resourceId: row.id,
    organizationId,
    service: input.service,
    metadata: { grantId: row.id, targetUserId: input.userId },
  });
  const grant = await getGrant(tx, row.id);
  if (!grant) throw new Error("Grant insert is not visible");
  return grant;
}

export async function updateServiceGrantStatus(
  tx: Transaction,
  actor: IamActor,
  grantId: string,
  status: "active" | "inactive"
): Promise<ServiceGrantView> {
  const [current] = await tx.select().from(serviceGrants).where(eq(serviceGrants.id, grantId)).for("update");
  if (!current) throw new DomainError("NOT_FOUND");
  if (current.status === "revoked") {
    throw new DomainError("VALIDATION_ERROR", {
      detail: "A revoked grant is terminal: create a new grant instead",
      issues: [{ path: "body:/status", code: "revoked", message: "The grant is revoked" }],
    });
  }
  if (current.status !== status) {
    await tx.update(serviceGrants).set({ status, updatedAt: new Date() }).where(eq(serviceGrants.id, grantId));
  }
  await recordAudit(tx, {
    action: "service_grant.updated",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "service_grant",
    resourceId: grantId,
    organizationId: current.organizationId,
    service: current.service,
    metadata: { grantId, targetUserId: current.userId, from: current.status, to: status },
  });
  const grant = await getGrant(tx, grantId);
  if (!grant) throw new Error("Grant update is not visible");
  return grant;
}

/** Terminal revocation; revoking a revoked grant succeeds again and is audited as idempotent. */
export async function revokeServiceGrant(
  tx: Transaction,
  actor: IamActor,
  grantId: string
): Promise<{ grant: ServiceGrantView; idempotent: boolean }> {
  const [current] = await tx.select().from(serviceGrants).where(eq(serviceGrants.id, grantId)).for("update");
  if (!current) throw new DomainError("NOT_FOUND");
  const idempotent = current.status === "revoked";
  if (!idempotent) {
    const now = new Date();
    await tx
      .update(serviceGrants)
      .set({ status: "revoked", revokedAt: now, revokedByUserId: actor.userId, updatedAt: now })
      .where(eq(serviceGrants.id, grantId));
  }
  await recordAudit(tx, {
    action: "service_grant.revoked",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "service_grant",
    resourceId: grantId,
    organizationId: current.organizationId,
    service: current.service,
    metadata: { grantId, targetUserId: current.userId, idempotent },
  });
  const grant = await getGrant(tx, grantId);
  if (!grant) throw new Error("Grant revocation is not visible");
  return { grant, idempotent };
}
