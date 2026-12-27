// Services and their catalogue of actions and resources (spec 1.3, v1 `docs/iam/service-catalogue.md`).
// The catalogue is global: entries belong to one service and every identifier starts with its key.
import { isPolicyIdentifier } from "@neotamia/permissions";
import { and, asc, eq, gt, sql } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { user } from "../../schema/auth";
import { iamCatalogEntries, services } from "../../schema/iam";
import { decodeCursor, mapUniqueViolation, toPage, uuidOrNil, type IamActor, type Page } from "./shared";

export type ServiceStatus = "active" | "inactive";
export type CatalogKind = "action" | "resource";

export interface ServiceView {
  key: string;
  name: string;
  status: ServiceStatus;
  owner: { userId: string; name: string };
  createdAt: Date;
  updatedAt: Date;
}

export interface CatalogEntryView {
  id: string;
  service: string;
  kind: CatalogKind;
  identifier: string;
  description: string | null;
  status: ServiceStatus;
  createdAt: Date;
}

const serviceColumns = {
  key: services.key,
  name: services.name,
  status: services.status,
  ownerUserId: services.ownerUserId,
  ownerName: user.name,
  createdAt: services.createdAt,
  updatedAt: services.updatedAt,
};

type ServiceRow = {
  key: string;
  name: string;
  status: ServiceStatus;
  ownerUserId: string;
  ownerName: string;
  createdAt: Date;
  updatedAt: Date;
};

function toService(row: ServiceRow): ServiceView {
  return {
    key: row.key,
    name: row.name,
    status: row.status,
    owner: { userId: row.ownerUserId, name: row.ownerName },
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toEntry(row: typeof iamCatalogEntries.$inferSelect): CatalogEntryView {
  return {
    id: row.id,
    service: row.service,
    kind: row.kind,
    identifier: row.identifier,
    description: row.description,
    status: row.status,
    createdAt: row.createdAt,
  };
}

export async function listServices(
  db: Executor,
  query: { cursor?: string; limit?: number }
): Promise<Page<ServiceView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 1);
  const rows = await db
    .select(serviceColumns)
    .from(services)
    .innerJoin(user, eq(user.id, services.ownerUserId))
    .where(after ? gt(services.key, String(after[0])) : undefined)
    .orderBy(asc(services.key))
    .limit(limit + 1);
  return toPage(rows, limit, toService, row => [row.key]);
}

export async function getService(db: Executor, key: string): Promise<ServiceView | null> {
  const [row] = await db
    .select(serviceColumns)
    .from(services)
    .innerJoin(user, eq(user.id, services.ownerUserId))
    .where(eq(services.key, key))
    .limit(1);
  return row ? toService(row) : null;
}

async function assertActiveUser(db: Executor, userId: string): Promise<void> {
  const [row] = await db
    .select({ id: user.id })
    .from(user)
    .where(and(eq(user.id, userId), eq(user.status, "active")))
    .limit(1);
  if (!row) throw new DomainError("PRINCIPAL_INVALID", { detail: "The owner must be an active user" });
}

export async function createService(
  tx: Transaction,
  actor: IamActor,
  input: { key: string; name: string; ownerUserId: string }
): Promise<ServiceView> {
  await assertActiveUser(tx, input.ownerUserId);
  await mapUniqueViolation(
    () => tx.insert(services).values({ key: input.key, name: input.name.trim(), ownerUserId: input.ownerUserId }),
    { services_pkey: "SERVICE_KEY_TAKEN" }
  );
  await recordAudit(tx, {
    action: "service.created",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "service",
    resourceId: input.key,
    service: input.key,
    metadata: { ownerUserId: input.ownerUserId },
  });
  const created = await getService(tx, input.key);
  if (!created) throw new Error("Service insert is not visible");
  return created;
}

export async function updateService(
  tx: Transaction,
  actor: IamActor,
  key: string,
  patch: { name?: string; status?: ServiceStatus; ownerUserId?: string }
): Promise<{ service: ServiceView; statusChanged: boolean }> {
  const [current] = await tx.select().from(services).where(eq(services.key, key)).for("update").limit(1);
  if (!current) throw new DomainError("NOT_FOUND");
  if (patch.ownerUserId !== undefined && patch.ownerUserId !== current.ownerUserId) {
    await assertActiveUser(tx, patch.ownerUserId);
  }
  const fields = Object.keys(patch).filter(field => patch[field as keyof typeof patch] !== undefined);
  await tx
    .update(services)
    .set({
      ...(patch.name === undefined ? {} : { name: patch.name.trim() }),
      ...(patch.status === undefined ? {} : { status: patch.status }),
      ...(patch.ownerUserId === undefined ? {} : { ownerUserId: patch.ownerUserId }),
      updatedAt: new Date(),
    })
    .where(eq(services.key, key));
  await recordAudit(tx, {
    action: "service.updated",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "service",
    resourceId: key,
    service: key,
    metadata: { fields: fields.toSorted().join(","), ownerUserId: patch.ownerUserId, status: patch.status },
  });
  const service = await getService(tx, key);
  if (!service) throw new Error("Service update is not visible");
  return { service, statusChanged: patch.status !== undefined && patch.status !== current.status };
}

/** Organizations whose effective policies mention the service (invalidation after a status change). */
export async function organizationsUsingService(db: Executor, service: string): Promise<string[]> {
  const rows = await db.execute<{ organization_id: string }>(sql`
    select organization_id from service_grants where service = ${service}
    union
    select organization_id from iam_policies where service = ${service}
  `);
  return rows.map(row => row.organization_id);
}

export async function listCatalog(
  db: Executor,
  service: string,
  query: { kind?: CatalogKind; status?: ServiceStatus; cursor?: string; limit?: number }
): Promise<Page<CatalogEntryView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 1);
  const rows = await db
    .select()
    .from(iamCatalogEntries)
    .where(
      and(
        eq(iamCatalogEntries.service, service),
        query.kind ? eq(iamCatalogEntries.kind, query.kind) : undefined,
        query.status ? eq(iamCatalogEntries.status, query.status) : undefined,
        after
          ? sql`(${iamCatalogEntries.kind}, ${iamCatalogEntries.identifier}, ${iamCatalogEntries.id}) > (select kind, identifier, id from iam_catalog_entries where id = ${uuidOrNil(after[0])}::uuid)`
          : undefined
      )
    )
    .orderBy(asc(iamCatalogEntries.kind), asc(iamCatalogEntries.identifier), asc(iamCatalogEntries.id))
    .limit(limit + 1);
  return toPage(rows, limit, toEntry, row => [row.id]);
}

function identifierIssue(message: string, code: string) {
  return new DomainError("VALIDATION_ERROR", { issues: [{ path: "body:/identifier", code, message }] });
}

export async function createCatalogEntry(
  tx: Transaction,
  actor: IamActor,
  service: string,
  input: { kind: CatalogKind; identifier: string; description?: string }
): Promise<CatalogEntryView> {
  const [owner] = await tx.select({ status: services.status }).from(services).where(eq(services.key, service));
  if (!owner) throw new DomainError("NOT_FOUND");
  if (owner.status !== "active") throw new DomainError("NOT_FOUND", { detail: "The service is inactive" });
  // Same identifier rules as policy documents, so every declared entry can appear in a policy.
  if (!isPolicyIdentifier(input.identifier, input.kind, service)) {
    throw identifierIssue(`Not a ${input.kind} identifier of the service ${service}`, "format");
  }
  const [row] = await mapUniqueViolation(
    () =>
      tx
        .insert(iamCatalogEntries)
        .values({
          service,
          kind: input.kind,
          identifier: input.identifier,
          description: input.description ?? null,
          createdByUserId: actor.userId,
        })
        .returning(),
    { iam_catalog_entries_service_kind_identifier_unique: "CATALOG_ENTRY_EXISTS" }
  );
  if (!row) throw new Error("Catalog insert returned no row");
  await recordAudit(tx, {
    action: "catalog.entry.created",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "catalog_entry",
    resourceId: row.id,
    service,
    metadata: { kind: row.kind, identifier: row.identifier },
  });
  return toEntry(row);
}

/** Service of a catalogue entry, for the owner check before the update. */
export async function catalogEntryService(db: Executor, entryId: string): Promise<string | null> {
  const [row] = await db
    .select({ service: iamCatalogEntries.service })
    .from(iamCatalogEntries)
    .where(eq(iamCatalogEntries.id, entryId))
    .limit(1);
  return row?.service ?? null;
}

export async function updateCatalogEntry(
  tx: Transaction,
  actor: IamActor,
  entryId: string,
  patch: { description?: string; status?: ServiceStatus }
): Promise<CatalogEntryView> {
  const [row] = await tx
    .update(iamCatalogEntries)
    .set({
      ...(patch.description === undefined ? {} : { description: patch.description }),
      ...(patch.status === undefined ? {} : { status: patch.status }),
      updatedAt: new Date(),
    })
    .where(eq(iamCatalogEntries.id, entryId))
    .returning();
  if (!row) throw new DomainError("NOT_FOUND");
  await recordAudit(tx, {
    action: "catalog.entry.updated",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "catalog_entry",
    resourceId: row.id,
    service: row.service,
    metadata: { identifier: row.identifier, status: patch.status },
  });
  return toEntry(row);
}

/**
 * Active catalogue of an active service, the context `validatePolicyDocument` checks every
 * identifier against. Null when the service is unknown or inactive.
 */
export async function activeCatalog(
  db: Executor,
  service: string
): Promise<{ actions: Set<string>; resources: Set<string> } | null> {
  const [owner] = await db.select({ status: services.status }).from(services).where(eq(services.key, service));
  if (!owner || owner.status !== "active") return null;
  const entries = await db
    .select({ kind: iamCatalogEntries.kind, identifier: iamCatalogEntries.identifier })
    .from(iamCatalogEntries)
    .where(and(eq(iamCatalogEntries.service, service), eq(iamCatalogEntries.status, "active")));
  return {
    actions: new Set(entries.filter(entry => entry.kind === "action").map(entry => entry.identifier)),
    resources: new Set(entries.filter(entry => entry.kind === "resource").map(entry => entry.identifier)),
  };
}
