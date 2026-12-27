import { sql } from "drizzle-orm";
import {
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  uniqueIndex,
  uuid,
  varchar,
} from "drizzle-orm/pg-core";
import type { PolicyDocument } from "@neotamia/permissions";
import { createdAt, tz, updatedAt } from "./_columns";
import { user } from "./auth";
import { organizationMembers, organizations, type OrganizationRole } from "./organizations";

export const services = pgTable(
  "services",
  {
    key: varchar("key", { length: 63 }).primaryKey(),
    name: varchar("name", { length: 160 }).notNull(),
    ownerUserId: text("owner_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    status: varchar("status", { length: 16 }).$type<"active" | "inactive">().notNull().default("active"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    index("services_owner_idx").on(t.ownerUserId),
    check("services_key_check", sql`${t.key} ~ '^[a-z][a-z0-9-]{0,62}$'`),
    check("services_name_check", sql`length(btrim(${t.name})) > 0`),
    check("services_status_check", sql`${t.status} in ('active', 'inactive')`),
  ]
);

export const iamCatalogEntries = pgTable(
  "iam_catalog_entries",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    service: varchar("service", { length: 63 })
      .notNull()
      .references(() => services.key, { onDelete: "restrict" }),
    kind: varchar("kind", { length: 16 }).$type<"action" | "resource">().notNull(),
    identifier: varchar("identifier", { length: 256 }).notNull(),
    description: varchar("description", { length: 500 }),
    status: varchar("status", { length: 16 }).$type<"active" | "inactive">().notNull().default("active"),
    createdByUserId: text("created_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("iam_catalog_entries_service_kind_identifier_unique").on(t.service, t.kind, t.identifier),
    index("iam_catalog_entries_lookup_idx").on(t.service, t.kind, t.status),
    check("iam_catalog_entries_kind_check", sql`${t.kind} in ('action', 'resource')`),
    check("iam_catalog_entries_status_check", sql`${t.status} in ('active', 'inactive')`),
    check("iam_catalog_entries_ownership_check", sql`starts_with(${t.identifier}, ${t.service} || ':')`),
  ]
);

export const serviceGrants = pgTable(
  "service_grants",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    organizationId: uuid("organization_id").notNull(),
    userId: text("user_id").notNull(),
    service: varchar("service", { length: 63 })
      .notNull()
      .references(() => services.key, { onDelete: "restrict" }),
    status: varchar("status", { length: 16 }).$type<"active" | "inactive" | "revoked">().notNull().default("active"),
    createdByUserId: text("created_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    revokedByUserId: text("revoked_by_user_id").references(() => user.id, { onDelete: "restrict" }),
    revokedAt: tz("revoked_at"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    /** A grant only exists for a member of the organization (cross-tenant integrity in the database). */
    foreignKey({
      name: "service_grants_membership_fk",
      columns: [t.organizationId, t.userId],
      foreignColumns: [organizationMembers.organizationId, organizationMembers.userId],
    }).onDelete("restrict"),
    uniqueIndex("service_grants_current_unique")
      .on(t.organizationId, t.service, t.userId)
      .where(sql`${t.status} <> 'revoked'`),
    index("service_grants_subject_idx").on(t.userId, t.organizationId, t.service, t.status),
    index("service_grants_org_service_idx").on(t.organizationId, t.service, t.status),
    check("service_grants_status_check", sql`${t.status} in ('active', 'inactive', 'revoked')`),
    check(
      "service_grants_revocation_check",
      sql`(${t.status} = 'revoked') = (${t.revokedAt} is not null and ${t.revokedByUserId} is not null)`
    ),
  ]
);

export const iamGroups = pgTable(
  "iam_groups",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    organizationId: uuid("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: varchar("name", { length: 160 }).notNull(),
    createdByUserId: text("created_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("iam_groups_organization_name_unique").on(t.organizationId, t.name),
    /** Target of the composite foreign keys (same organization). */
    uniqueIndex("iam_groups_id_organization_unique").on(t.id, t.organizationId),
    check("iam_groups_name_check", sql`length(btrim(${t.name})) > 0`),
  ]
);

export const iamGroupMembers = pgTable(
  "iam_group_members",
  {
    groupId: uuid("group_id").notNull(),
    organizationId: uuid("organization_id").notNull(),
    userId: text("user_id").notNull(),
    addedByUserId: text("added_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
  },
  t => [
    primaryKey({ columns: [t.groupId, t.userId] }),
    foreignKey({
      name: "iam_group_members_group_fk",
      columns: [t.groupId, t.organizationId],
      foreignColumns: [iamGroups.id, iamGroups.organizationId],
    }).onDelete("cascade"),
    foreignKey({
      name: "iam_group_members_membership_fk",
      columns: [t.organizationId, t.userId],
      foreignColumns: [organizationMembers.organizationId, organizationMembers.userId],
    }).onDelete("restrict"),
    index("iam_group_members_user_idx").on(t.userId, t.organizationId),
  ]
);

export const iamPolicies = pgTable(
  "iam_policies",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    organizationId: uuid("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    service: varchar("service", { length: 63 })
      .notNull()
      .references(() => services.key, { onDelete: "restrict" }),
    name: varchar("name", { length: 160 }).notNull(),
    status: varchar("status", { length: 16 }).$type<"active" | "inactive">().notNull().default("active"),
    currentVersion: integer("current_version").notNull().default(1),
    createdByUserId: text("created_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("iam_policies_scope_name_unique").on(t.organizationId, t.service, t.name),
    uniqueIndex("iam_policies_id_organization_unique").on(t.id, t.organizationId),
    index("iam_policies_scope_idx").on(t.organizationId, t.service, t.status),
    check("iam_policies_name_check", sql`length(btrim(${t.name})) > 0`),
    check("iam_policies_status_check", sql`${t.status} in ('active', 'inactive')`),
    check("iam_policies_current_version_check", sql`${t.currentVersion} > 0`),
  ]
);

/** Immutable versions: no application update (trigger in the custom migration). */
export const iamPolicyVersions = pgTable(
  "iam_policy_versions",
  {
    policyId: uuid("policy_id")
      .notNull()
      .references(() => iamPolicies.id, { onDelete: "cascade" }),
    version: integer("version").notNull(),
    document: jsonb("document").$type<PolicyDocument>().notNull(),
    documentHash: varchar("document_hash", { length: 64 }).notNull(),
    sourceVersion: integer("source_version"),
    createdByUserId: text("created_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
  },
  t => [
    primaryKey({ columns: [t.policyId, t.version] }),
    check("iam_policy_versions_version_check", sql`${t.version} > 0`),
    check(
      "iam_policy_versions_source_check",
      sql`${t.sourceVersion} is null or (${t.sourceVersion} > 0 and ${t.sourceVersion} < ${t.version})`
    ),
    check("iam_policy_versions_hash_check", sql`${t.documentHash} ~ '^[0-9a-f]{64}$'`),
    check("iam_policy_versions_size_check", sql`pg_column_size(${t.document}) <= 65536`),
  ]
);

export type IamPrincipalType = "user" | "group" | "role";

export const iamPolicyAttachments = pgTable(
  "iam_policy_attachments",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    policyId: uuid("policy_id").notNull(),
    organizationId: uuid("organization_id").notNull(),
    principalType: varchar("principal_type", { length: 16 }).$type<IamPrincipalType>().notNull(),
    principalUserId: text("principal_user_id"),
    principalGroupId: uuid("principal_group_id"),
    principalRole: varchar("principal_role", { length: 16 }).$type<OrganizationRole>(),
    createdByUserId: text("created_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    detachedByUserId: text("detached_by_user_id").references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
    detachedAt: tz("detached_at"),
  },
  t => [
    foreignKey({
      name: "iam_policy_attachments_policy_fk",
      columns: [t.policyId, t.organizationId],
      foreignColumns: [iamPolicies.id, iamPolicies.organizationId],
    }).onDelete("cascade"),
    foreignKey({
      name: "iam_policy_attachments_group_fk",
      columns: [t.principalGroupId, t.organizationId],
      foreignColumns: [iamGroups.id, iamGroups.organizationId],
    }).onDelete("restrict"),
    foreignKey({
      name: "iam_policy_attachments_member_fk",
      columns: [t.organizationId, t.principalUserId],
      foreignColumns: [organizationMembers.organizationId, organizationMembers.userId],
    }).onDelete("restrict"),
    uniqueIndex("iam_policy_attachments_user_active_unique")
      .on(t.policyId, t.principalUserId)
      .where(sql`${t.detachedAt} is null and ${t.principalType} = 'user'`),
    uniqueIndex("iam_policy_attachments_group_active_unique")
      .on(t.policyId, t.principalGroupId)
      .where(sql`${t.detachedAt} is null and ${t.principalType} = 'group'`),
    uniqueIndex("iam_policy_attachments_role_active_unique")
      .on(t.policyId, t.principalRole)
      .where(sql`${t.detachedAt} is null and ${t.principalType} = 'role'`),
    index("iam_policy_attachments_resolution_idx").on(t.organizationId, t.principalType, t.detachedAt),
    check(
      "iam_policy_attachments_principal_check",
      sql`
    (${t.principalType} = 'user' and ${t.principalUserId} is not null and ${t.principalGroupId} is null and ${t.principalRole} is null) or
    (${t.principalType} = 'group' and ${t.principalGroupId} is not null and ${t.principalUserId} is null and ${t.principalRole} is null) or
    (${t.principalType} = 'role' and ${t.principalRole} in ('owner', 'admin', 'member') and ${t.principalUserId} is null and ${t.principalGroupId} is null)`
    ),
    check("iam_policy_attachments_detachment_check", sql`(${t.detachedAt} is null) = (${t.detachedByUserId} is null)`),
  ]
);
