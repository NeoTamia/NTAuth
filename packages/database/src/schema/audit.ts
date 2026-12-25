import { sql } from "drizzle-orm";
import { check, index, jsonb, pgTable, text, uuid, varchar } from "drizzle-orm/pg-core";
import { createdAt } from "./_columns";

/** Append-only. No foreign keys: an `on delete set null` would be an update, which the trigger refuses. */
export const auditEvents = pgTable(
  "audit_events",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    actorType: varchar("actor_type", { length: 16 }).$type<"user" | "system" | "client">().notNull(),
    actorUserId: text("actor_user_id"),
    clientId: text("client_id"),
    action: varchar("action", { length: 128 }).notNull(),
    resourceType: varchar("resource_type", { length: 64 }).notNull(),
    resourceId: text("resource_id"),
    organizationId: uuid("organization_id"),
    service: varchar("service", { length: 63 }),
    outcome: varchar("outcome", { length: 16 }).$type<"success" | "denied" | "failure">().notNull(),
    /** Always the server-generated UUID of the request (SEC-06). */
    requestId: uuid("request_id").notNull(),
    metadata: jsonb("metadata").$type<Record<string, string | number | boolean | null>>().notNull().default({}),
    createdAt: createdAt(),
  },
  t => [
    index("audit_events_created_idx").on(t.createdAt),
    index("audit_events_actor_idx").on(t.actorUserId, t.createdAt.desc(), t.id.desc()),
    index("audit_events_organization_idx").on(t.organizationId, t.createdAt.desc(), t.id.desc()),
    index("audit_events_service_idx").on(t.service, t.createdAt.desc(), t.id.desc()),
    index("audit_events_action_idx").on(t.action, t.createdAt.desc()),
    check("audit_events_actor_type_check", sql`${t.actorType} in ('user', 'system', 'client')`),
    check("audit_events_outcome_check", sql`${t.outcome} in ('success', 'denied', 'failure')`),
    check("audit_events_action_check", sql`${t.action} ~ '^[a-z][a-z0-9_.-]*$'`),
    check(
      "audit_events_metadata_check",
      sql`jsonb_typeof(${t.metadata}) = 'object' and pg_column_size(${t.metadata}) <= 4096`
    ),
  ]
);
