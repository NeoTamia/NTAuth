// @better-auth/oauth-provider 1.7.32 tables (generator output, see auth.ts) and NTAuth OAuth tables.
import { sql } from "drizzle-orm";
import { boolean, check, index, integer, jsonb, pgTable, text, uniqueIndex, uuid, varchar } from "drizzle-orm/pg-core";
import { createdAt, tz, updatedAt } from "./_columns";
import { session, user } from "./auth";
import { organizations } from "./organizations";

export const oauthClient = pgTable(
  "oauth_client",
  {
    id: text("id").primaryKey(),
    clientId: text("client_id").notNull(),
    /** Hash only (`storeClientSecret` is `"hashed"` with the `jwt` plugin), null for a public client. */
    clientSecret: text("client_secret"),
    clientDiscoveryId: text("client_discovery_id"),
    disabled: boolean("disabled").default(false),
    /**
     * NTAuth (NTAUTH-140): set to the time of each disabling; the verifier refuses an access token
     * whose `iat` is earlier, so re-enabling the client revives none of them. Null: never disabled.
     */
    tokensValidAfter: tz("tokens_valid_after"),
    skipConsent: boolean("skip_consent"),
    enableEndSession: boolean("enable_end_session"),
    subjectType: text("subject_type"),
    scopes: text("scopes").array(),
    /** `client_credentials` is disabled in V1: always empty (constraint). */
    clientCredentialsScopes: text("client_credentials_scopes")
      .array()
      .default(sql`'{}'::text[]`),
    /** NTAuth keeps `set null` (the generator emits `cascade`): removing an admin keeps their clients. */
    userId: text("user_id").references(() => user.id, { onDelete: "set null" }),
    name: text("name"),
    uri: text("uri"),
    icon: text("icon"),
    contacts: text("contacts").array(),
    tos: text("tos"),
    policy: text("policy"),
    softwareId: text("software_id"),
    softwareVersion: text("software_version"),
    softwareStatement: text("software_statement"),
    redirectUris: text("redirect_uris").array().notNull(),
    postLogoutRedirectUris: text("post_logout_redirect_uris").array(),
    backchannelLogoutUri: text("backchannel_logout_uri"),
    backchannelLogoutSessionRequired: boolean("backchannel_logout_session_required"),
    tokenEndpointAuthMethod: text("token_endpoint_auth_method"),
    /** Replaces the 1.6 `type` column (`web` for NTScout). */
    applicationType: text("application_type"),
    jwks: text("jwks"),
    jwksUri: text("jwks_uri"),
    grantTypes: text("grant_types").array(),
    responseTypes: text("response_types").array(),
    requirePKCE: boolean("require_pkce"),
    dpopBoundAccessTokens: boolean("dpop_bound_access_tokens").default(false),
    /** NTAuth: key of the IAM service this client serves (for example "ntscout"). */
    referenceId: text("reference_id"),
    metadata: jsonb("metadata").$type<Record<string, unknown>>(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    uniqueIndex("oauth_client_client_id_unique").on(t.clientId),
    index("oauth_client_user_id_idx").on(t.userId),
    check("oauth_client_redirect_uris_check", sql`cardinality(${t.redirectUris}) between 1 and 20`),
    check("oauth_client_client_credentials_check", sql`coalesce(cardinality(${t.clientCredentialsScopes}), 0) = 0`),
  ]
);

/** Protected resources (RFC 8707), replacing the 1.6 `validAudiences`: one row per service audience. */
export const oauthResource = pgTable(
  "oauth_resource",
  {
    id: text("id").primaryKey(),
    /** Exact `resource` parameter and audience, for example "urn:neotamia:service:ntscout". */
    identifier: text("identifier").notNull(),
    name: text("name").notNull(),
    accessTokenTtl: integer("access_token_ttl"),
    refreshTokenTtl: integer("refresh_token_ttl"),
    signingAlgorithm: text("signing_algorithm"),
    signingKeyId: text("signing_key_id"),
    allowedScopes: text("allowed_scopes").array(),
    customClaims: jsonb("custom_claims").$type<Record<string, unknown>>(),
    dpopBoundAccessTokensRequired: boolean("dpop_bound_access_tokens_required").default(false),
    disabled: boolean("disabled").default(false),
    policyVersion: integer("policy_version").default(1),
    metadata: jsonb("metadata").$type<Record<string, unknown>>(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [uniqueIndex("oauth_resource_identifier_unique").on(t.identifier)]
);

/** Client to resource link: required by default, otherwise `authorize` answers `invalid_target`. */
export const oauthClientResource = pgTable(
  "oauth_client_resource",
  {
    id: text("id").primaryKey(),
    clientId: text("client_id")
      .notNull()
      .references(() => oauthClient.clientId, { onDelete: "cascade" }),
    /** References `oauth_resource.identifier`, not `id`. */
    resourceId: text("resource_id")
      .notNull()
      .references(() => oauthResource.identifier, { onDelete: "cascade" }),
    metadata: jsonb("metadata").$type<Record<string, unknown>>(),
    createdAt: createdAt(),
  },
  t => [
    uniqueIndex("oauth_client_resource_client_resource_unique").on(t.clientId, t.resourceId),
    index("oauth_client_resource_resource_id_idx").on(t.resourceId),
  ]
);

/** Replay protection of `client_assertion` (private_key_jwt); empty in V1, kept because the plugin expects it. */
export const oauthClientAssertion = pgTable("oauth_client_assertion", {
  id: text("id").primaryKey(),
  expiresAt: tz("expires_at").notNull(),
});

export const oauthRefreshToken = pgTable(
  "oauth_refresh_token",
  {
    id: text("id").primaryKey(),
    /** Hash only (`storeTokens: "hashed"`, the default). */
    token: text("token").notNull(),
    clientId: text("client_id")
      .notNull()
      .references(() => oauthClient.clientId, { onDelete: "cascade" }),
    sessionId: text("session_id").references(() => session.id, { onDelete: "set null" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** Organization bound server-side (the `consentReferenceId` result, SEC-22). */
    referenceId: text("reference_id"),
    authorizationCodeId: text("authorization_code_id"),
    resources: text("resources").array(),
    requestedUserInfoClaims: text("requested_user_info_claims").array(),
    expiresAt: tz("expires_at").notNull(),
    createdAt: createdAt(),
    revoked: tz("revoked"),
    rotatedAt: tz("rotated_at"),
    /** Encrypted response replayable during `refreshTokenReuseInterval`; NTAuth sets 0, so always null. */
    rotationReplayResponse: text("rotation_replay_response"),
    rotationReplayExpiresAt: tz("rotation_replay_expires_at"),
    authTime: tz("auth_time"),
    /** DPoP binding (`cnf`); null in V1. */
    confirmation: jsonb("confirmation").$type<Record<string, unknown>>(),
    scopes: text("scopes").array().notNull(),
  },
  t => [
    uniqueIndex("oauth_refresh_token_token_unique").on(t.token),
    index("oauth_refresh_token_client_id_idx").on(t.clientId),
    index("oauth_refresh_token_session_id_idx").on(t.sessionId),
    index("oauth_refresh_token_authorization_code_id_idx").on(t.authorizationCodeId),
    index("oauth_refresh_token_user_reference_idx").on(t.userId, t.referenceId),
    check("oauth_refresh_token_no_replay_response_check", sql`${t.rotationReplayResponse} is null`),
  ]
);

export const oauthAccessToken = pgTable(
  "oauth_access_token",
  {
    id: text("id").primaryKey(),
    /** Opaque tokens only (no `resource`); NTScout audience JWTs are not stored here. */
    token: text("token").notNull(),
    clientId: text("client_id")
      .notNull()
      .references(() => oauthClient.clientId, { onDelete: "cascade" }),
    sessionId: text("session_id").references(() => session.id, { onDelete: "set null" }),
    userId: text("user_id").references(() => user.id, { onDelete: "cascade" }),
    referenceId: text("reference_id"),
    authorizationCodeId: text("authorization_code_id"),
    resources: text("resources").array(),
    requestedUserInfoClaims: text("requested_user_info_claims").array(),
    refreshId: text("refresh_id").references(() => oauthRefreshToken.id, { onDelete: "cascade" }),
    expiresAt: tz("expires_at").notNull(),
    createdAt: createdAt(),
    revoked: tz("revoked"),
    confirmation: jsonb("confirmation").$type<Record<string, unknown>>(),
    scopes: text("scopes").array().notNull(),
  },
  t => [
    uniqueIndex("oauth_access_token_token_unique").on(t.token),
    index("oauth_access_token_client_id_idx").on(t.clientId),
    index("oauth_access_token_session_id_idx").on(t.sessionId),
    index("oauth_access_token_user_id_idx").on(t.userId),
    index("oauth_access_token_authorization_code_id_idx").on(t.authorizationCodeId),
    index("oauth_access_token_refresh_id_idx").on(t.refreshId),
  ]
);

export const oauthConsent = pgTable(
  "oauth_consent",
  {
    id: text("id").primaryKey(),
    clientId: text("client_id")
      .notNull()
      .references(() => oauthClient.clientId, { onDelete: "cascade" }),
    userId: text("user_id").references(() => user.id, { onDelete: "cascade" }),
    /** Organization (the `consentReferenceId` result): one consent per user, client and organization (D9). */
    referenceId: text("reference_id"),
    resources: text("resources").array(),
    requestedUserInfoClaims: text("requested_user_info_claims").array(),
    scopes: text("scopes").array().notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  t => [
    index("oauth_consent_client_id_idx").on(t.clientId),
    index("oauth_consent_user_reference_idx").on(t.userId, t.referenceId),
  ]
);

/** NTAuth: revocation of JWT access tokens by `jti` (32-character random string, not a UUID). */
export const oauthTokenRevocations = pgTable(
  "oauth_token_revocations",
  {
    jti: text("jti").primaryKey(),
    clientId: text("client_id")
      .notNull()
      .references(() => oauthClient.clientId, { onDelete: "cascade" }),
    /** Null for a token refreshed through `offline_access` after its session ended (no `sid`). */
    sessionId: text("session_id"),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    expiresAt: tz("expires_at").notNull(),
    revokedAt: tz("revoked_at").notNull().defaultNow(),
  },
  t => [
    index("oauth_token_revocations_expires_at_idx").on(t.expiresAt),
    index("oauth_token_revocations_session_id_idx").on(t.sessionId),
  ]
);

/** NTAuth: organization chosen during an authorization (P7 steps 4 and 5). */
export const oauthAuthorizationContexts = pgTable(
  "oauth_authorization_contexts",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    sessionId: text("session_id")
      .notNull()
      .references(() => session.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    clientId: text("client_id")
      .notNull()
      .references(() => oauthClient.clientId, { onDelete: "cascade" }),
    /**
     * SHA-256 hex of the canonical authorization request: parameters sorted by key then value, after
     * removing `sig`, `exp`, `ba_iat`, `ba_pl`, `ba_param` and `prompt`. Better Auth hooks never see `sig`
     * (`getOAuthProviderState().query` omits it); the page computes the same key after verifying the
     * signature (`verifyOAuthQueryParams`). One function in `better-auth-internals.ts` (SEC-13).
     */
    requestHash: varchar("request_hash", { length: 64 }).notNull(),
    organizationId: uuid("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    expiresAt: tz("expires_at").notNull(),
    createdAt: createdAt(),
  },
  t => [
    uniqueIndex("oauth_authorization_contexts_session_request_unique").on(t.sessionId, t.requestHash),
    index("oauth_authorization_contexts_expires_at_idx").on(t.expiresAt),
    check("oauth_authorization_contexts_hash_check", sql`${t.requestHash} ~ '^[0-9a-f]{64}$'`),
  ]
);
