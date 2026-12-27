// Better Auth 1.7.32 tables, exactly as `bunx auth@1.7.32 generate` emits them with the
// `@better-auth/drizzle-adapter/relations-v2` adapter (snake case, singular names), rewritten with
// timestamptz and defaults, plus the NTAuth extensions marked below. A Better Auth upgrade reruns the
// generator and the schema contract test (SEC-10).
import { sql } from "drizzle-orm";
import { boolean, check, index, integer, pgTable, text, uniqueIndex, varchar } from "drizzle-orm/pg-core";
import { createdAt, tz, updatedAt } from "./_columns";
import type { UserStatus } from "@neotamia/ntauth-contracts";

// Declared once, in the contracts (see organizations.ts).

export type { UserStatus };

export const user = pgTable(
  "user",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    email: text("email").notNull(),
    emailVerified: boolean("email_verified").notNull().default(false),
    image: text("image"),
    /** NTAuth (`additionalFields`, `input: false`). */
    status: varchar("status", { length: 16 }).$type<UserStatus>().notNull().default("active"),
    /** NTAuth (`additionalFields`, `input: false`). */
    statusChangedAt: tz("status_changed_at"),
    /** NTAuth (`additionalFields`, `input: false`). */
    deletedAt: tz("deleted_at"),
    /**
     * NTAuth, unknown to Better Auth: bumped first by every revocation of the user's refresh tokens,
     * so a refresh rotation in flight sees it and drops the token it just minted (V2-04).
     */
    authGeneration: integer("auth_generation").notNull().default(0),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("user_email_unique").on(t.email),
    index("user_status_idx").on(t.status),
    check("user_status_check", sql`${t.status} in ('active', 'suspended', 'deactivated', 'deleted')`),
    check("user_deleted_at_check", sql`(${t.status} = 'deleted') = (${t.deletedAt} is not null)`),
    check("user_email_normalized_check", sql`${t.email} = lower(btrim(${t.email}))`),
    check("user_name_check", sql`length(${t.name}) <= 160`),
  ]
);

export const session = pgTable(
  "session",
  {
    id: text("id").primaryKey(),
    token: text("token").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    expiresAt: tz("expires_at").notNull(),
    /** Always null: NTAuth never stores IP addresses (NTAUTH-57). */
    ipAddress: text("ip_address"),
    /** Browser family only (Chrome, Firefox, Safari, Edge, Other). */
    userAgent: text("user_agent"),
    /** NTAuth: MFA elevation of this session (SEC-03, SEC-04); `additionalFields`, `input: false`. */
    mfaVerifiedUntil: tz("mfa_verified_until"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("session_token_unique").on(t.token),
    index("session_user_id_idx").on(t.userId),
    index("session_expires_at_idx").on(t.expiresAt),
    check("session_ip_address_check", sql`${t.ipAddress} is null`),
  ]
);

export const account = pgTable(
  "account",
  {
    id: text("id").primaryKey(),
    accountId: text("account_id").notNull(),
    providerId: text("provider_id").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    accessToken: text("access_token"),
    refreshToken: text("refresh_token"),
    idToken: text("id_token"),
    accessTokenExpiresAt: tz("access_token_expires_at"),
    refreshTokenExpiresAt: tz("refresh_token_expires_at"),
    scope: text("scope"),
    password: text("password"),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    index("account_user_id_idx").on(t.userId),
    uniqueIndex("account_provider_account_unique").on(t.providerId, t.accountId),
  ]
);

export const verification = pgTable(
  "verification",
  {
    id: text("id").primaryKey(),
    identifier: text("identifier").notNull(),
    value: text("value").notNull(),
    expiresAt: tz("expires_at").notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [index("verification_identifier_idx").on(t.identifier), index("verification_expires_at_idx").on(t.expiresAt)]
);

/** Signing keys of the `jwt` plugin; `private_key` is an envelope encrypted with BETTER_AUTH_SECRETS (SEC-15). */
export const jwks = pgTable("jwks", {
  id: text("id").primaryKey(),
  publicKey: text("public_key").notNull(),
  privateKey: text("private_key").notNull(),
  createdAt: createdAt(),
  expiresAt: tz("expires_at"),
  alg: text("alg"),
  crv: text("crv"),
});
