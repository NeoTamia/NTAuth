import { sql } from "drizzle-orm";
import {
  bigint,
  check,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
  uniqueIndex,
  uuid,
  varchar,
} from "drizzle-orm/pg-core";
import { createdAt, tz, updatedAt } from "./_columns";
import { user } from "./auth";
import type { MembershipStatus, OrganizationRole, OrganizationStatus } from "@neotamia/ntauth-contracts";

// One declaration per name across the workspace: the API's declaration bundle flattens names and
// refuses two different `OrganizationRole` (TS2300). The contracts are the source.

export type { MembershipStatus, OrganizationRole, OrganizationStatus };
export type InvitationStatus = "pending" | "accepted" | "cancelled";

export const platformRoleAssignments = pgTable(
  "platform_role_assignments",
  {
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    role: varchar("role", { length: 32 }).$type<"platform_admin">().notNull(),
    /** Null only for the bootstrap administrator. */
    createdByUserId: text("created_by_user_id").references(() => user.id, { onDelete: "restrict" }),
    createdAt: createdAt(),
  },
  t => [
    primaryKey({ columns: [t.userId, t.role] }),
    check("platform_role_assignments_role_check", sql`${t.role} in ('platform_admin')`),
  ]
);

export const organizations = pgTable(
  "organizations",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    name: varchar("name", { length: 160 }).notNull(),
    slug: varchar("slug", { length: 80 }).notNull(),
    status: varchar("status", { length: 16 }).$type<OrganizationStatus>().notNull().default("active"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("organizations_slug_unique").on(t.slug),
    check("organizations_name_check", sql`length(btrim(${t.name})) > 0`),
    check("organizations_slug_check", sql`${t.slug} ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'`),
    check("organizations_status_check", sql`${t.status} in ('active', 'suspended')`),
  ]
);

export const organizationMembers = pgTable(
  "organization_members",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    organizationId: uuid("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    role: varchar("role", { length: 16 }).$type<OrganizationRole>().notNull(),
    status: varchar("status", { length: 16 }).$type<MembershipStatus>().notNull().default("active"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("organization_members_org_user_unique").on(t.organizationId, t.userId),
    index("organization_members_user_id_idx").on(t.userId, t.status),
    index("organization_members_org_role_status_idx").on(t.organizationId, t.role, t.status),
    check("organization_members_role_check", sql`${t.role} in ('owner', 'admin', 'member')`),
    check("organization_members_status_check", sql`${t.status} in ('active', 'suspended', 'removed')`),
  ]
);

export const invitations = pgTable(
  "invitations",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    organizationId: uuid("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    email: varchar("email", { length: 320 }).notNull(),
    role: varchar("role", { length: 16 }).$type<OrganizationRole>().notNull(),
    tokenHash: varchar("token_hash", { length: 64 }).notNull(),
    status: varchar("status", { length: 16 }).$type<InvitationStatus>().notNull().default("pending"),
    invitedByUserId: text("invited_by_user_id")
      .notNull()
      .references(() => user.id, { onDelete: "restrict" }),
    acceptedUserId: text("accepted_user_id").references(() => user.id, { onDelete: "restrict" }),
    expiresAt: tz("expires_at").notNull(),
    acceptedAt: tz("accepted_at"),
    cancelledAt: tz("cancelled_at"),
    createdAt: createdAt(),
  },
  t => [
    uniqueIndex("invitations_token_hash_unique").on(t.tokenHash),
    /** One pending invitation per organization and email: re-inviting cancels the previous one in the same transaction. */
    uniqueIndex("invitations_pending_unique")
      .on(t.organizationId, t.email)
      .where(sql`${t.status} = 'pending'`),
    index("invitations_organization_status_idx").on(t.organizationId, t.status, t.createdAt),
    check("invitations_email_normalized_check", sql`${t.email} = lower(btrim(${t.email}))`),
    check("invitations_role_check", sql`${t.role} in ('owner', 'admin', 'member')`),
    check("invitations_status_check", sql`${t.status} in ('pending', 'accepted', 'cancelled')`),
    check("invitations_token_hash_check", sql`${t.tokenHash} ~ '^[0-9a-f]{64}$'`),
    check(
      "invitations_state_check",
      sql`(${t.status} = 'accepted') = (${t.acceptedAt} is not null and ${t.acceptedUserId} is not null) and (${t.status} = 'cancelled') = (${t.cancelledAt} is not null)`
    ),
  ]
);

export const passwordResetRequests = pgTable(
  "password_reset_requests",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    tokenHash: varchar("token_hash", { length: 64 }).notNull(),
    expiresAt: tz("expires_at").notNull(),
    /** Use, or replacement by a newer request. */
    usedAt: tz("used_at"),
    createdAt: createdAt(),
  },
  t => [
    uniqueIndex("password_reset_requests_token_hash_unique").on(t.tokenHash),
    index("password_reset_requests_user_idx").on(t.userId, t.createdAt),
    check("password_reset_token_hash_check", sql`${t.tokenHash} ~ '^[0-9a-f]{64}$'`),
  ]
);

/** One verified enrollment and at most one pending enrollment coexist (SEC-03). */
export const mfaEnrollments = pgTable(
  "mfa_enrollments",
  {
    userId: text("user_id")
      .primaryKey()
      .references(() => user.id, { onDelete: "cascade" }),
    /** Verified secret encrypted as `v<n>:<iv>:<ciphertext>` (DATA_ENCRYPTION_KEYS keyring, SEC-15). */
    encryptedSecret: text("encrypted_secret"),
    verifiedAt: tz("verified_at"),
    /** Last consumed TOTP step: replay protection, across sessions too. */
    lastUsedCounter: bigint("last_used_counter", { mode: "number" }),
    pendingEncryptedSecret: text("pending_encrypted_secret"),
    pendingExpiresAt: tz("pending_expires_at"),
    failedAttempts: integer("failed_attempts").notNull().default(0),
    lockedUntil: tz("locked_until"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    check("mfa_verified_pair_check", sql`(${t.encryptedSecret} is null) = (${t.verifiedAt} is null)`),
    check("mfa_pending_pair_check", sql`(${t.pendingEncryptedSecret} is null) = (${t.pendingExpiresAt} is null)`),
    check(
      "mfa_secret_format_check",
      sql`(${t.encryptedSecret} is null or ${t.encryptedSecret} ~ '^v[0-9]+:') and (${t.pendingEncryptedSecret} is null or ${t.pendingEncryptedSecret} ~ '^v[0-9]+:')`
    ),
    check("mfa_counter_check", sql`${t.lastUsedCounter} is null or ${t.lastUsedCounter} >= 0`),
    check("mfa_failed_attempts_check", sql`${t.failedAttempts} >= 0`),
  ]
);
