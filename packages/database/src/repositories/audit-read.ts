// Owned by lot L2: audit reads and export (P10, SEC-27). Published through
// `repositories/organizations` because the package exports repositories by directory.
import { and, desc, eq, gte, inArray, lt, or, sql, type SQL } from "drizzle-orm";
import { AUDIT_ACTIONS, type AuditScalar } from "../audit";
import type { Executor } from "../client";
import { auditEvents } from "../schema/audit";
import { user } from "../schema/auth";
import { services } from "../schema/iam";
import { organizationMembers, organizations } from "../schema/organizations";
import { decodeCursor, pageLimit, timestampKey, toPage, type Page, type PageInput } from "./organizations/shared";

export const AUDIT_RETENTION_DAYS = 365;
export const AUDIT_EXPORT_MAX_ROWS = 10_000;

/** What a reader may see: the whole platform, or events of some organizations or services. */
export type AuditReadScope =
  { kind: "platform" } | { kind: "limited"; organizationIds: readonly string[]; services: readonly string[] };

export interface AuditQueryInput extends PageInput {
  organizationId?: string | undefined;
  service?: string | undefined;
  actorUserId?: string | undefined;
  /** Exact action, or a prefix ending with `*` (`member.*`). */
  action?: string | undefined;
  outcome?: "success" | "denied" | "failure" | undefined;
  from?: Date | undefined;
  to?: Date | undefined;
}

export interface AuditEventRecord {
  id: string;
  createdAt: Date;
  requestId: string;
  actor: { type: "user" | "system" | "client"; userId: string | null; label: string | null; clientId: string | null };
  action: string;
  outcome: "success" | "denied" | "failure";
  resourceType: string;
  resourceId: string | null;
  organizationId: string | null;
  service: string | null;
  metadata: Record<string, AuditScalar>;
}

/**
 * Metadata as stored was already filtered at write time; filtering again on read keeps a key that
 * a later release drops from an allowlist out of the API too.
 */
export function publicAuditMetadata(action: string, metadata: Record<string, unknown>): Record<string, AuditScalar> {
  const allowed: readonly string[] = Object.hasOwn(AUDIT_ACTIONS, action)
    ? AUDIT_ACTIONS[action as keyof typeof AUDIT_ACTIONS]
    : [];
  const result: Record<string, AuditScalar> = {};
  for (const key of allowed) {
    const value = metadata[key];
    if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      result[key] = typeof value === "string" ? value.slice(0, 512) : value;
    }
  }
  return result;
}

function actionFilter(action: string): SQL {
  if (!action.endsWith("*")) return eq(auditEvents.action, action);
  const prefix = action.slice(0, -1).replace(/[\\%_*]/g, character => `\\${character}`);
  return sql`${auditEvents.action} like ${`${prefix}%`}`;
}

function scopeFilter(scope: AuditReadScope): SQL | undefined {
  if (scope.kind === "platform") return undefined;
  const parts = [
    scope.organizationIds.length > 0 ? inArray(auditEvents.organizationId, [...scope.organizationIds]) : undefined,
    scope.services.length > 0 ? inArray(auditEvents.service, [...scope.services]) : undefined,
  ].filter(part => part !== undefined);
  return parts.length > 0 ? or(...parts) : sql`false`;
}

function filters(
  scope: AuditReadScope,
  input: AuditQueryInput,
  now: Date,
  cursor: string[] | undefined
): SQL | undefined {
  const retention = new Date(now.getTime() - AUDIT_RETENTION_DAYS * 24 * 60 * 60 * 1000);
  return and(
    scopeFilter(scope),
    gte(auditEvents.createdAt, retention),
    input.organizationId ? eq(auditEvents.organizationId, input.organizationId) : undefined,
    input.service ? eq(auditEvents.service, input.service) : undefined,
    input.actorUserId ? eq(auditEvents.actorUserId, input.actorUserId) : undefined,
    input.action ? actionFilter(input.action) : undefined,
    input.outcome ? eq(auditEvents.outcome, input.outcome) : undefined,
    input.from ? gte(auditEvents.createdAt, input.from) : undefined,
    input.to ? lt(auditEvents.createdAt, input.to) : undefined,
    cursor
      ? sql`(${auditEvents.createdAt}, ${auditEvents.id}) < (${cursor[0]}::timestamptz, ${cursor[1]}::uuid)`
      : undefined
  );
}

const columns = {
  id: auditEvents.id,
  createdAt: auditEvents.createdAt,
  cursorKey: timestampKey(auditEvents.createdAt),
  requestId: auditEvents.requestId,
  actorType: auditEvents.actorType,
  actorUserId: auditEvents.actorUserId,
  actorLabel: sql<string | null>`nullif(${user.name}, '')`,
  clientId: auditEvents.clientId,
  action: auditEvents.action,
  outcome: auditEvents.outcome,
  resourceType: auditEvents.resourceType,
  resourceId: auditEvents.resourceId,
  organizationId: auditEvents.organizationId,
  service: auditEvents.service,
  metadata: auditEvents.metadata,
};

type AuditRow = {
  id: string;
  createdAt: Date;
  cursorKey: string;
  requestId: string;
  actorType: "user" | "system" | "client";
  actorUserId: string | null;
  actorLabel: string | null;
  clientId: string | null;
  action: string;
  outcome: "success" | "denied" | "failure";
  resourceType: string;
  resourceId: string | null;
  organizationId: string | null;
  service: string | null;
  metadata: Record<string, unknown>;
};

function toRecord(row: AuditRow): AuditEventRecord {
  return {
    id: row.id,
    createdAt: row.createdAt,
    requestId: row.requestId,
    actor: { type: row.actorType, userId: row.actorUserId, label: row.actorLabel, clientId: row.clientId },
    action: row.action,
    outcome: row.outcome,
    resourceType: row.resourceType,
    resourceId: row.resourceId,
    organizationId: row.organizationId,
    service: row.service,
    metadata: publicAuditMetadata(row.action, row.metadata),
  };
}

async function selectEvents(
  db: Executor,
  scope: AuditReadScope,
  input: AuditQueryInput,
  now: Date,
  cursor: string[] | undefined,
  limit: number
): Promise<AuditRow[]> {
  return db
    .select(columns)
    .from(auditEvents)
    .leftJoin(user, eq(user.id, auditEvents.actorUserId))
    .where(filters(scope, input, now, cursor))
    .orderBy(desc(auditEvents.createdAt), desc(auditEvents.id))
    .limit(limit);
}

/** Newest first, stable cursor on (created_at, id), within the 365-day retention. */
export async function listAuditEvents(
  db: Executor,
  scope: AuditReadScope,
  input: AuditQueryInput,
  now: Date
): Promise<Page<AuditEventRecord>> {
  const limit = pageLimit(input);
  const rows = await selectEvents(db, scope, input, now, decodeCursor(input.cursor, 2), limit + 1);
  const page = toPage(rows, limit, row => [row.cursorKey, row.id]);
  return { items: page.items.map(toRecord), nextCursor: page.nextCursor };
}

/** Same filters as the listing (cursor ignored), at most 10 000 rows. */
export async function exportAuditEvents(
  db: Executor,
  scope: AuditReadScope,
  input: AuditQueryInput,
  now: Date,
  maxRows = AUDIT_EXPORT_MAX_ROWS
): Promise<{ events: AuditEventRecord[]; truncated: boolean }> {
  const rows = await selectEvents(db, scope, input, now, undefined, maxRows + 1);
  return { events: rows.slice(0, maxRows).map(toRecord), truncated: rows.length > maxRows };
}

export interface AuditScopes {
  organizations: { id: string; name: string }[];
  services: string[];
}

/** Organizations the user owns or administers (active membership) and services they own. */
export async function auditScopesOf(db: Executor, userId: string): Promise<AuditScopes> {
  const ownOrganizations = await db
    .select({ id: organizations.id, name: organizations.name })
    .from(organizationMembers)
    .innerJoin(organizations, eq(organizations.id, organizationMembers.organizationId))
    .where(
      and(
        eq(organizationMembers.userId, userId),
        eq(organizationMembers.status, "active"),
        inArray(organizationMembers.role, ["owner", "admin"])
      )
    )
    .orderBy(organizations.name, organizations.id)
    .limit(500);
  const ownServices = await db
    .select({ key: services.key })
    .from(services)
    .where(eq(services.ownerUserId, userId))
    .orderBy(services.key)
    .limit(500);
  return { organizations: ownOrganizations, services: ownServices.map(row => row.key) };
}

/** Every organization and service, for an elevated platform administrator. */
export async function allAuditScopes(db: Executor): Promise<AuditScopes> {
  const allOrganizations = await db
    .select({ id: organizations.id, name: organizations.name })
    .from(organizations)
    .orderBy(organizations.name, organizations.id)
    .limit(500);
  const allServices = await db.select({ key: services.key }).from(services).orderBy(services.key).limit(500);
  return { organizations: allOrganizations, services: allServices.map(row => row.key) };
}
