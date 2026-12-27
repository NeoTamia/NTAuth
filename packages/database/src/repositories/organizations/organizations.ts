// Organizations: listing, creation by a platform administrator, rename (owner) and suspension (PA).
import type { OrganizationStatus } from "@neotamia/ntauth-contracts";
import { and, asc, eq, ilike, or, sql, type SQL } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Database, Executor } from "../../client";
import { DomainError } from "../../errors";
import type { IamInvalidationScope } from "../iam";
import { organizationMembers, organizations } from "../../schema/organizations";
import { withTransaction } from "../../transaction";
import { authorityOf, lockOrganization, type OrganizationActor } from "./access";
import {
  auditDenials,
  containsPattern,
  decodeCursor,
  isUniqueViolation,
  isUuid,
  pageLimit,
  revokeOrganizationTokens,
  toPage,
  type Page,
  type PageInput,
  type RequestActor,
} from "./shared";

export interface OrganizationRecord {
  id: string;
  name: string;
  slug: string;
  status: OrganizationStatus;
  memberCount: number;
  createdAt: Date;
  updatedAt: Date;
}

// Correlated subqueries name the outer table explicitly: Drizzle renders a column of the selected
// table without its table name, which would bind to the subquery's own `id`.
const memberCount = sql<number>`(
  select count(*)::int from organization_members m
  where m.organization_id = "organizations"."id" and m.status = 'active'
)`.mapWith(Number);

const organizationColumns = {
  id: organizations.id,
  name: organizations.name,
  slug: organizations.slug,
  status: organizations.status,
  memberCount,
  createdAt: organizations.createdAt,
  updatedAt: organizations.updatedAt,
};

export interface OrganizationListInput extends PageInput {
  /** Every organization (elevated platform administrator), or those the user owns or administers. */
  scope: { kind: "all" } | { kind: "administered"; userId: string };
  query?: string | undefined;
  status?: OrganizationStatus | undefined;
}

export async function listOrganizations(db: Executor, input: OrganizationListInput): Promise<Page<OrganizationRecord>> {
  const limit = pageLimit(input);
  const cursor = decodeCursor(input.cursor, 2);
  const filters: (SQL | undefined)[] = [
    input.status ? eq(organizations.status, input.status) : undefined,
    input.query
      ? or(
          ilike(organizations.name, containsPattern(input.query)),
          ilike(organizations.slug, containsPattern(input.query))
        )
      : undefined,
    cursor ? sql`(${organizations.name}, ${organizations.id}) > (${cursor[0]}, ${cursor[1]}::uuid)` : undefined,
  ];
  if (input.scope.kind === "administered") {
    filters.push(sql`exists (
      select 1 from organization_members m
      where m.organization_id = "organizations"."id" and m.user_id = ${input.scope.userId}
        and m.status = 'active' and m.role in ('owner', 'admin')
    )`);
  }
  const rows = await db
    .select(organizationColumns)
    .from(organizations)
    .where(and(...filters))
    .orderBy(asc(organizations.name), asc(organizations.id))
    .limit(limit + 1);
  return toPage(rows, limit, row => [row.name, row.id]);
}

export async function getOrganization(db: Executor, organizationId: string): Promise<OrganizationRecord | null> {
  if (!isUuid(organizationId)) return null;
  const [row] = await db.select(organizationColumns).from(organizations).where(eq(organizations.id, organizationId));
  return row ?? null;
}

async function requireOrganization(db: Executor, organizationId: string): Promise<OrganizationRecord> {
  const row = await getOrganization(db, organizationId);
  if (!row) throw new DomainError("NOT_FOUND");
  return row;
}

/** Platform administrators create organizations; the first owner joins through an invitation (P3). */
export async function createOrganization(
  db: Database,
  input: { actor: RequestActor; name: string; slug: string }
): Promise<OrganizationRecord> {
  try {
    return await withTransaction(db, async tx => {
      const [row] = await tx
        .insert(organizations)
        .values({ name: input.name.trim(), slug: input.slug })
        .returning({ id: organizations.id });
      if (!row) throw new Error("Organization insert returned no row");
      await recordAudit(tx, {
        action: "organization.created",
        outcome: "success",
        actor: { type: "user", userId: input.actor.userId },
        requestId: input.actor.requestId,
        resourceType: "organization",
        resourceId: row.id,
        organizationId: row.id,
        metadata: { slug: input.slug },
      });
      return requireOrganization(tx, row.id);
    });
  } catch (error) {
    if (isUniqueViolation(error, "organizations_slug_unique")) throw new DomainError("ORGANIZATION_SLUG_TAKEN");
    throw error;
  }
}

export interface OrganizationUpdateResult {
  organization: OrganizationRecord;
  /** Effective policies to recompute once the transaction committed. */
  invalidations: IamInvalidationScope[];
}

/**
 * `name`: owner (or elevated platform administrator). `status`: elevated platform administrator
 * only. Suspension revokes the OAuth tokens bound to the organization and invalidates the
 * effective policies of every member.
 */
export async function updateOrganization(
  db: Database,
  input: {
    actor: OrganizationActor;
    organizationId: string;
    name?: string | undefined;
    status?: OrganizationStatus | undefined;
  }
): Promise<OrganizationUpdateResult> {
  const fields = [input.name === undefined ? null : "name", input.status === undefined ? null : "status"].filter(
    field => field !== null
  );
  const action =
    input.status !== undefined && input.name === undefined ? "organization.status_changed" : "organization.updated";
  return auditDenials(
    db,
    {
      action,
      actor: { type: "user", userId: input.actor.userId },
      requestId: input.actor.requestId,
      resourceType: "organization",
      resourceId: input.organizationId,
      organizationId: input.organizationId,
      metadata: { fields: fields.join(",") },
    },
    () =>
      withTransaction(db, async tx => {
        const organization = await lockOrganization(tx, input.organizationId);
        if (input.status !== undefined && !input.actor.platformAdmin) {
          throw new DomainError("FORBIDDEN", { detail: "Only a platform administrator changes the status" });
        }
        const authority = await authorityOf(tx, organization, input.actor);
        if (input.name !== undefined && authority !== "owner") {
          throw new DomainError("FORBIDDEN", { detail: "Only an owner renames the organization" });
        }
        const name = input.name?.trim();
        const nameChanged = name !== undefined && name !== organization.name;
        const statusChanged = input.status !== undefined && input.status !== organization.status;
        const invalidations: IamInvalidationScope[] = [];
        if (!nameChanged && !statusChanged)
          return { organization: await requireOrganization(tx, organization.id), invalidations };

        await tx
          .update(organizations)
          .set({ ...(nameChanged ? { name } : {}), ...(statusChanged ? { status: input.status } : {}) })
          .where(eq(organizations.id, organization.id));
        if (statusChanged) {
          if (input.status === "suspended") await revokeOrganizationTokens(tx, organization.id);
          const members = await tx
            .select({ userId: organizationMembers.userId })
            .from(organizationMembers)
            .where(
              and(eq(organizationMembers.organizationId, organization.id), eq(organizationMembers.status, "active"))
            );
          for (const member of members) {
            invalidations.push({ kind: "member", organizationId: organization.id, userId: member.userId });
          }
        }
        const changed = [nameChanged ? "name" : null, statusChanged ? "status" : null].filter(field => field !== null);
        const statusMetadata = statusChanged ? { from: organization.status, to: input.status } : {};
        await recordAudit(tx, {
          action: statusChanged && !nameChanged ? "organization.status_changed" : "organization.updated",
          outcome: "success",
          actor: { type: "user", userId: input.actor.userId },
          requestId: input.actor.requestId,
          resourceType: "organization",
          resourceId: organization.id,
          organizationId: organization.id,
          metadata: { fields: changed.join(","), ...statusMetadata },
        });
        return { organization: await requireOrganization(tx, organization.id), invalidations };
      })
  );
}
