CREATE TABLE "audit_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"actor_type" varchar(16) NOT NULL,
	"actor_user_id" text,
	"client_id" text,
	"action" varchar(128) NOT NULL,
	"resource_type" varchar(64) NOT NULL,
	"resource_id" text,
	"organization_id" uuid,
	"service" varchar(63),
	"outcome" varchar(16) NOT NULL,
	"request_id" uuid NOT NULL,
	"metadata" jsonb DEFAULT '{}' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "audit_events_actor_type_check" CHECK ("actor_type" in ('user', 'system', 'client')),
	CONSTRAINT "audit_events_outcome_check" CHECK ("outcome" in ('success', 'denied', 'failure')),
	CONSTRAINT "audit_events_action_check" CHECK ("action" ~ '^[a-z][a-z0-9_.-]*$'),
	CONSTRAINT "audit_events_metadata_check" CHECK (jsonb_typeof("metadata") = 'object' and pg_column_size("metadata") <= 4096)
);
--> statement-breakpoint
CREATE TABLE "account" (
	"id" text PRIMARY KEY,
	"account_id" text NOT NULL,
	"provider_id" text NOT NULL,
	"user_id" text NOT NULL,
	"access_token" text,
	"refresh_token" text,
	"id_token" text,
	"access_token_expires_at" timestamp with time zone,
	"refresh_token_expires_at" timestamp with time zone,
	"scope" text,
	"password" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "jwks" (
	"id" text PRIMARY KEY,
	"public_key" text NOT NULL,
	"private_key" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone,
	"alg" text,
	"crv" text
);
--> statement-breakpoint
CREATE TABLE "session" (
	"id" text PRIMARY KEY,
	"token" text NOT NULL,
	"user_id" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"ip_address" text,
	"user_agent" text,
	"mfa_verified_until" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "session_ip_address_check" CHECK ("ip_address" is null)
);
--> statement-breakpoint
CREATE TABLE "user" (
	"id" text PRIMARY KEY,
	"name" text NOT NULL,
	"email" text NOT NULL,
	"email_verified" boolean DEFAULT false NOT NULL,
	"image" text,
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"status_changed_at" timestamp with time zone,
	"deleted_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "user_status_check" CHECK ("status" in ('active', 'suspended', 'deactivated', 'deleted')),
	CONSTRAINT "user_deleted_at_check" CHECK (("status" = 'deleted') = ("deleted_at" is not null)),
	CONSTRAINT "user_email_normalized_check" CHECK ("email" = lower(btrim("email"))),
	CONSTRAINT "user_name_check" CHECK (length("name") <= 160)
);
--> statement-breakpoint
CREATE TABLE "verification" (
	"id" text PRIMARY KEY,
	"identifier" text NOT NULL,
	"value" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "iam_catalog_entries" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"service" varchar(63) NOT NULL,
	"kind" varchar(16) NOT NULL,
	"identifier" varchar(256) NOT NULL,
	"description" varchar(500),
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"created_by_user_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iam_catalog_entries_kind_check" CHECK ("kind" in ('action', 'resource')),
	CONSTRAINT "iam_catalog_entries_status_check" CHECK ("status" in ('active', 'inactive')),
	CONSTRAINT "iam_catalog_entries_ownership_check" CHECK (starts_with("identifier", "service" || ':'))
);
--> statement-breakpoint
CREATE TABLE "iam_group_members" (
	"group_id" uuid,
	"organization_id" uuid NOT NULL,
	"user_id" text,
	"added_by_user_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iam_group_members_pkey" PRIMARY KEY("group_id","user_id")
);
--> statement-breakpoint
CREATE TABLE "iam_groups" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"organization_id" uuid NOT NULL,
	"name" varchar(160) NOT NULL,
	"created_by_user_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iam_groups_name_check" CHECK (length(btrim("name")) > 0)
);
--> statement-breakpoint
CREATE TABLE "iam_policies" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"organization_id" uuid NOT NULL,
	"service" varchar(63) NOT NULL,
	"name" varchar(160) NOT NULL,
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"current_version" integer DEFAULT 1 NOT NULL,
	"created_by_user_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iam_policies_name_check" CHECK (length(btrim("name")) > 0),
	CONSTRAINT "iam_policies_status_check" CHECK ("status" in ('active', 'inactive')),
	CONSTRAINT "iam_policies_current_version_check" CHECK ("current_version" > 0)
);
--> statement-breakpoint
CREATE TABLE "iam_policy_attachments" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"policy_id" uuid NOT NULL,
	"organization_id" uuid NOT NULL,
	"principal_type" varchar(16) NOT NULL,
	"principal_user_id" text,
	"principal_group_id" uuid,
	"principal_role" varchar(16),
	"created_by_user_id" text NOT NULL,
	"detached_by_user_id" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"detached_at" timestamp with time zone,
	CONSTRAINT "iam_policy_attachments_principal_check" CHECK (
    ("principal_type" = 'user' and "principal_user_id" is not null and "principal_group_id" is null and "principal_role" is null) or
    ("principal_type" = 'group' and "principal_group_id" is not null and "principal_user_id" is null and "principal_role" is null) or
    ("principal_type" = 'role' and "principal_role" in ('owner', 'admin', 'member') and "principal_user_id" is null and "principal_group_id" is null)),
	CONSTRAINT "iam_policy_attachments_detachment_check" CHECK (("detached_at" is null) = ("detached_by_user_id" is null))
);
--> statement-breakpoint
CREATE TABLE "iam_policy_versions" (
	"policy_id" uuid,
	"version" integer,
	"document" jsonb NOT NULL,
	"document_hash" varchar(64) NOT NULL,
	"source_version" integer,
	"created_by_user_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "iam_policy_versions_pkey" PRIMARY KEY("policy_id","version"),
	CONSTRAINT "iam_policy_versions_version_check" CHECK ("version" > 0),
	CONSTRAINT "iam_policy_versions_source_check" CHECK ("source_version" is null or ("source_version" > 0 and "source_version" < "version")),
	CONSTRAINT "iam_policy_versions_hash_check" CHECK ("document_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "iam_policy_versions_size_check" CHECK (pg_column_size("document") <= 65536)
);
--> statement-breakpoint
CREATE TABLE "service_grants" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"organization_id" uuid NOT NULL,
	"user_id" text NOT NULL,
	"service" varchar(63) NOT NULL,
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"created_by_user_id" text NOT NULL,
	"revoked_by_user_id" text,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "service_grants_status_check" CHECK ("status" in ('active', 'inactive', 'revoked')),
	CONSTRAINT "service_grants_revocation_check" CHECK (("status" = 'revoked') = ("revoked_at" is not null and "revoked_by_user_id" is not null))
);
--> statement-breakpoint
CREATE TABLE "services" (
	"key" varchar(63) PRIMARY KEY,
	"name" varchar(160) NOT NULL,
	"owner_user_id" text NOT NULL,
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "services_key_check" CHECK ("key" ~ '^[a-z][a-z0-9-]{0,62}$'),
	CONSTRAINT "services_name_check" CHECK (length(btrim("name")) > 0),
	CONSTRAINT "services_status_check" CHECK ("status" in ('active', 'inactive'))
);
--> statement-breakpoint
CREATE TABLE "jobs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"type" varchar(128) NOT NULL,
	"deduplication_key" varchar(160),
	"payload" jsonb NOT NULL,
	"encrypted_payload" text,
	"status" varchar(16) DEFAULT 'available' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"max_attempts" integer DEFAULT 5 NOT NULL,
	"available_at" timestamp with time zone DEFAULT now() NOT NULL,
	"locked_at" timestamp with time zone,
	"locked_by" varchar(128),
	"last_error_code" varchar(64),
	"completed_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "jobs_status_check" CHECK ("status" in ('available', 'running', 'completed', 'failed')),
	CONSTRAINT "jobs_attempts_check" CHECK ("attempts" >= 0 and "max_attempts" > 0),
	CONSTRAINT "jobs_terminal_check" CHECK ("status" not in ('completed', 'failed') or ("completed_at" is not null and "encrypted_payload" is null)),
	CONSTRAINT "jobs_encrypted_payload_check" CHECK ("encrypted_payload" is null or "encrypted_payload" ~ '^v[0-9]+:')
);
--> statement-breakpoint
CREATE TABLE "oauth_access_token" (
	"id" text PRIMARY KEY,
	"token" text NOT NULL,
	"client_id" text NOT NULL,
	"session_id" text,
	"user_id" text,
	"reference_id" text,
	"authorization_code_id" text,
	"resources" text[],
	"requested_user_info_claims" text[],
	"refresh_id" text,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked" timestamp with time zone,
	"confirmation" jsonb,
	"scopes" text[] NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_authorization_contexts" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"session_id" text NOT NULL,
	"user_id" text NOT NULL,
	"client_id" text NOT NULL,
	"request_hash" varchar(64) NOT NULL,
	"organization_id" uuid NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "oauth_authorization_contexts_hash_check" CHECK ("request_hash" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE TABLE "oauth_client" (
	"id" text PRIMARY KEY,
	"client_id" text NOT NULL,
	"client_secret" text,
	"client_discovery_id" text,
	"disabled" boolean DEFAULT false,
	"skip_consent" boolean,
	"enable_end_session" boolean,
	"subject_type" text,
	"scopes" text[],
	"client_credentials_scopes" text[] DEFAULT '{}'::text[],
	"user_id" text,
	"name" text,
	"uri" text,
	"icon" text,
	"contacts" text[],
	"tos" text,
	"policy" text,
	"software_id" text,
	"software_version" text,
	"software_statement" text,
	"redirect_uris" text[] NOT NULL,
	"post_logout_redirect_uris" text[],
	"backchannel_logout_uri" text,
	"backchannel_logout_session_required" boolean,
	"token_endpoint_auth_method" text,
	"application_type" text,
	"jwks" text,
	"jwks_uri" text,
	"grant_types" text[],
	"response_types" text[],
	"require_pkce" boolean,
	"dpop_bound_access_tokens" boolean DEFAULT false,
	"reference_id" text,
	"metadata" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "oauth_client_redirect_uris_check" CHECK (cardinality("redirect_uris") between 1 and 20),
	CONSTRAINT "oauth_client_client_credentials_check" CHECK (coalesce(cardinality("client_credentials_scopes"), 0) = 0)
);
--> statement-breakpoint
CREATE TABLE "oauth_client_assertion" (
	"id" text PRIMARY KEY,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_client_resource" (
	"id" text PRIMARY KEY,
	"client_id" text NOT NULL,
	"resource_id" text NOT NULL,
	"metadata" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_consent" (
	"id" text PRIMARY KEY,
	"client_id" text NOT NULL,
	"user_id" text,
	"reference_id" text,
	"resources" text[],
	"requested_user_info_claims" text[],
	"scopes" text[] NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_refresh_token" (
	"id" text PRIMARY KEY,
	"token" text NOT NULL,
	"client_id" text NOT NULL,
	"session_id" text,
	"user_id" text NOT NULL,
	"reference_id" text,
	"authorization_code_id" text,
	"resources" text[],
	"requested_user_info_claims" text[],
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked" timestamp with time zone,
	"rotated_at" timestamp with time zone,
	"rotation_replay_response" text,
	"rotation_replay_expires_at" timestamp with time zone,
	"auth_time" timestamp with time zone,
	"confirmation" jsonb,
	"scopes" text[] NOT NULL,
	CONSTRAINT "oauth_refresh_token_no_replay_response_check" CHECK ("rotation_replay_response" is null)
);
--> statement-breakpoint
CREATE TABLE "oauth_resource" (
	"id" text PRIMARY KEY,
	"identifier" text NOT NULL,
	"name" text NOT NULL,
	"access_token_ttl" integer,
	"refresh_token_ttl" integer,
	"signing_algorithm" text,
	"signing_key_id" text,
	"allowed_scopes" text[],
	"custom_claims" jsonb,
	"dpop_bound_access_tokens_required" boolean DEFAULT false,
	"disabled" boolean DEFAULT false,
	"policy_version" integer DEFAULT 1,
	"metadata" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_token_revocations" (
	"jti" text PRIMARY KEY,
	"client_id" text NOT NULL,
	"session_id" text NOT NULL,
	"user_id" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"revoked_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "invitations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"organization_id" uuid NOT NULL,
	"email" varchar(320) NOT NULL,
	"role" varchar(16) NOT NULL,
	"token_hash" varchar(64) NOT NULL,
	"status" varchar(16) DEFAULT 'pending' NOT NULL,
	"invited_by_user_id" text NOT NULL,
	"accepted_user_id" text,
	"expires_at" timestamp with time zone NOT NULL,
	"accepted_at" timestamp with time zone,
	"cancelled_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "invitations_email_normalized_check" CHECK ("email" = lower(btrim("email"))),
	CONSTRAINT "invitations_role_check" CHECK ("role" in ('owner', 'admin', 'member')),
	CONSTRAINT "invitations_status_check" CHECK ("status" in ('pending', 'accepted', 'cancelled')),
	CONSTRAINT "invitations_token_hash_check" CHECK ("token_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "invitations_state_check" CHECK (("status" = 'accepted') = ("accepted_at" is not null and "accepted_user_id" is not null) and ("status" = 'cancelled') = ("cancelled_at" is not null))
);
--> statement-breakpoint
CREATE TABLE "mfa_enrollments" (
	"user_id" text PRIMARY KEY,
	"encrypted_secret" text,
	"verified_at" timestamp with time zone,
	"last_used_counter" bigint,
	"pending_encrypted_secret" text,
	"pending_expires_at" timestamp with time zone,
	"failed_attempts" integer DEFAULT 0 NOT NULL,
	"locked_until" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "mfa_verified_pair_check" CHECK (("encrypted_secret" is null) = ("verified_at" is null)),
	CONSTRAINT "mfa_pending_pair_check" CHECK (("pending_encrypted_secret" is null) = ("pending_expires_at" is null)),
	CONSTRAINT "mfa_secret_format_check" CHECK (("encrypted_secret" is null or "encrypted_secret" ~ '^v[0-9]+:') and ("pending_encrypted_secret" is null or "pending_encrypted_secret" ~ '^v[0-9]+:')),
	CONSTRAINT "mfa_counter_check" CHECK ("last_used_counter" is null or "last_used_counter" >= 0),
	CONSTRAINT "mfa_failed_attempts_check" CHECK ("failed_attempts" >= 0)
);
--> statement-breakpoint
CREATE TABLE "organization_members" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"organization_id" uuid NOT NULL,
	"user_id" text NOT NULL,
	"role" varchar(16) NOT NULL,
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "organization_members_role_check" CHECK ("role" in ('owner', 'admin', 'member')),
	CONSTRAINT "organization_members_status_check" CHECK ("status" in ('active', 'suspended', 'removed'))
);
--> statement-breakpoint
CREATE TABLE "organizations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"name" varchar(160) NOT NULL,
	"slug" varchar(80) NOT NULL,
	"status" varchar(16) DEFAULT 'active' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "organizations_name_check" CHECK (length(btrim("name")) > 0),
	CONSTRAINT "organizations_slug_check" CHECK ("slug" ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'),
	CONSTRAINT "organizations_status_check" CHECK ("status" in ('active', 'suspended'))
);
--> statement-breakpoint
CREATE TABLE "password_reset_requests" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	"user_id" text NOT NULL,
	"token_hash" varchar(64) NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"used_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "password_reset_token_hash_check" CHECK ("token_hash" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE TABLE "platform_role_assignments" (
	"user_id" text,
	"role" varchar(32),
	"created_by_user_id" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "platform_role_assignments_pkey" PRIMARY KEY("user_id","role"),
	CONSTRAINT "platform_role_assignments_role_check" CHECK ("role" in ('platform_admin'))
);
--> statement-breakpoint
CREATE INDEX "audit_events_created_idx" ON "audit_events" ("created_at");--> statement-breakpoint
CREATE INDEX "audit_events_actor_idx" ON "audit_events" ("actor_user_id","created_at" DESC NULLS LAST,"id" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "audit_events_organization_idx" ON "audit_events" ("organization_id","created_at" DESC NULLS LAST,"id" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "audit_events_service_idx" ON "audit_events" ("service","created_at" DESC NULLS LAST,"id" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "audit_events_action_idx" ON "audit_events" ("action","created_at" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "account_user_id_idx" ON "account" ("user_id");--> statement-breakpoint
CREATE UNIQUE INDEX "account_provider_account_unique" ON "account" ("provider_id","account_id");--> statement-breakpoint
CREATE UNIQUE INDEX "session_token_unique" ON "session" ("token");--> statement-breakpoint
CREATE INDEX "session_user_id_idx" ON "session" ("user_id");--> statement-breakpoint
CREATE INDEX "session_expires_at_idx" ON "session" ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "user_email_unique" ON "user" ("email");--> statement-breakpoint
CREATE INDEX "user_status_idx" ON "user" ("status");--> statement-breakpoint
CREATE INDEX "verification_identifier_idx" ON "verification" ("identifier");--> statement-breakpoint
CREATE INDEX "verification_expires_at_idx" ON "verification" ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "iam_catalog_entries_service_kind_identifier_unique" ON "iam_catalog_entries" ("service","kind","identifier");--> statement-breakpoint
CREATE INDEX "iam_catalog_entries_lookup_idx" ON "iam_catalog_entries" ("service","kind","status");--> statement-breakpoint
CREATE INDEX "iam_group_members_user_idx" ON "iam_group_members" ("user_id","organization_id");--> statement-breakpoint
CREATE UNIQUE INDEX "iam_groups_organization_name_unique" ON "iam_groups" ("organization_id","name");--> statement-breakpoint
CREATE UNIQUE INDEX "iam_groups_id_organization_unique" ON "iam_groups" ("id","organization_id");--> statement-breakpoint
CREATE UNIQUE INDEX "iam_policies_scope_name_unique" ON "iam_policies" ("organization_id","service","name");--> statement-breakpoint
CREATE UNIQUE INDEX "iam_policies_id_organization_unique" ON "iam_policies" ("id","organization_id");--> statement-breakpoint
CREATE INDEX "iam_policies_scope_idx" ON "iam_policies" ("organization_id","service","status");--> statement-breakpoint
CREATE UNIQUE INDEX "iam_policy_attachments_user_active_unique" ON "iam_policy_attachments" ("policy_id","principal_user_id") WHERE "detached_at" is null and "principal_type" = 'user';--> statement-breakpoint
CREATE UNIQUE INDEX "iam_policy_attachments_group_active_unique" ON "iam_policy_attachments" ("policy_id","principal_group_id") WHERE "detached_at" is null and "principal_type" = 'group';--> statement-breakpoint
CREATE UNIQUE INDEX "iam_policy_attachments_role_active_unique" ON "iam_policy_attachments" ("policy_id","principal_role") WHERE "detached_at" is null and "principal_type" = 'role';--> statement-breakpoint
CREATE INDEX "iam_policy_attachments_resolution_idx" ON "iam_policy_attachments" ("organization_id","principal_type","detached_at");--> statement-breakpoint
CREATE UNIQUE INDEX "service_grants_current_unique" ON "service_grants" ("organization_id","service","user_id") WHERE "status" <> 'revoked';--> statement-breakpoint
CREATE INDEX "service_grants_subject_idx" ON "service_grants" ("user_id","organization_id","service","status");--> statement-breakpoint
CREATE INDEX "service_grants_org_service_idx" ON "service_grants" ("organization_id","service","status");--> statement-breakpoint
CREATE INDEX "services_owner_idx" ON "services" ("owner_user_id");--> statement-breakpoint
CREATE UNIQUE INDEX "jobs_deduplication_key_unique" ON "jobs" ("deduplication_key");--> statement-breakpoint
CREATE INDEX "jobs_available_idx" ON "jobs" ("status","available_at");--> statement-breakpoint
CREATE INDEX "jobs_retention_idx" ON "jobs" ("status","completed_at");--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_access_token_token_unique" ON "oauth_access_token" ("token");--> statement-breakpoint
CREATE INDEX "oauth_access_token_client_id_idx" ON "oauth_access_token" ("client_id");--> statement-breakpoint
CREATE INDEX "oauth_access_token_session_id_idx" ON "oauth_access_token" ("session_id");--> statement-breakpoint
CREATE INDEX "oauth_access_token_user_id_idx" ON "oauth_access_token" ("user_id");--> statement-breakpoint
CREATE INDEX "oauth_access_token_authorization_code_id_idx" ON "oauth_access_token" ("authorization_code_id");--> statement-breakpoint
CREATE INDEX "oauth_access_token_refresh_id_idx" ON "oauth_access_token" ("refresh_id");--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_authorization_contexts_session_request_unique" ON "oauth_authorization_contexts" ("session_id","request_hash");--> statement-breakpoint
CREATE INDEX "oauth_authorization_contexts_expires_at_idx" ON "oauth_authorization_contexts" ("expires_at");--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_client_client_id_unique" ON "oauth_client" ("client_id");--> statement-breakpoint
CREATE INDEX "oauth_client_user_id_idx" ON "oauth_client" ("user_id");--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_client_resource_client_resource_unique" ON "oauth_client_resource" ("client_id","resource_id");--> statement-breakpoint
CREATE INDEX "oauth_client_resource_resource_id_idx" ON "oauth_client_resource" ("resource_id");--> statement-breakpoint
CREATE INDEX "oauth_consent_client_id_idx" ON "oauth_consent" ("client_id");--> statement-breakpoint
CREATE INDEX "oauth_consent_user_reference_idx" ON "oauth_consent" ("user_id","reference_id");--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_refresh_token_token_unique" ON "oauth_refresh_token" ("token");--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_client_id_idx" ON "oauth_refresh_token" ("client_id");--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_session_id_idx" ON "oauth_refresh_token" ("session_id");--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_authorization_code_id_idx" ON "oauth_refresh_token" ("authorization_code_id");--> statement-breakpoint
CREATE INDEX "oauth_refresh_token_user_reference_idx" ON "oauth_refresh_token" ("user_id","reference_id");--> statement-breakpoint
CREATE UNIQUE INDEX "oauth_resource_identifier_unique" ON "oauth_resource" ("identifier");--> statement-breakpoint
CREATE INDEX "oauth_token_revocations_expires_at_idx" ON "oauth_token_revocations" ("expires_at");--> statement-breakpoint
CREATE INDEX "oauth_token_revocations_session_id_idx" ON "oauth_token_revocations" ("session_id");--> statement-breakpoint
CREATE UNIQUE INDEX "invitations_token_hash_unique" ON "invitations" ("token_hash");--> statement-breakpoint
CREATE UNIQUE INDEX "invitations_pending_unique" ON "invitations" ("organization_id","email") WHERE "status" = 'pending';--> statement-breakpoint
CREATE INDEX "invitations_organization_status_idx" ON "invitations" ("organization_id","status","created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "organization_members_org_user_unique" ON "organization_members" ("organization_id","user_id");--> statement-breakpoint
CREATE INDEX "organization_members_user_id_idx" ON "organization_members" ("user_id","status");--> statement-breakpoint
CREATE INDEX "organization_members_org_role_status_idx" ON "organization_members" ("organization_id","role","status");--> statement-breakpoint
CREATE UNIQUE INDEX "organizations_slug_unique" ON "organizations" ("slug");--> statement-breakpoint
CREATE UNIQUE INDEX "password_reset_requests_token_hash_unique" ON "password_reset_requests" ("token_hash");--> statement-breakpoint
CREATE INDEX "password_reset_requests_user_idx" ON "password_reset_requests" ("user_id","created_at");--> statement-breakpoint
ALTER TABLE "account" ADD CONSTRAINT "account_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "session" ADD CONSTRAINT "session_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "iam_catalog_entries" ADD CONSTRAINT "iam_catalog_entries_service_services_key_fkey" FOREIGN KEY ("service") REFERENCES "services"("key") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_catalog_entries" ADD CONSTRAINT "iam_catalog_entries_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_group_members" ADD CONSTRAINT "iam_group_members_added_by_user_id_user_id_fkey" FOREIGN KEY ("added_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_group_members" ADD CONSTRAINT "iam_group_members_group_fk" FOREIGN KEY ("group_id","organization_id") REFERENCES "iam_groups"("id","organization_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "iam_group_members" ADD CONSTRAINT "iam_group_members_membership_fk" FOREIGN KEY ("organization_id","user_id") REFERENCES "organization_members"("organization_id","user_id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_groups" ADD CONSTRAINT "iam_groups_organization_id_organizations_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "iam_groups" ADD CONSTRAINT "iam_groups_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policies" ADD CONSTRAINT "iam_policies_organization_id_organizations_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "iam_policies" ADD CONSTRAINT "iam_policies_service_services_key_fkey" FOREIGN KEY ("service") REFERENCES "services"("key") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policies" ADD CONSTRAINT "iam_policies_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policy_attachments" ADD CONSTRAINT "iam_policy_attachments_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policy_attachments" ADD CONSTRAINT "iam_policy_attachments_detached_by_user_id_user_id_fkey" FOREIGN KEY ("detached_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policy_attachments" ADD CONSTRAINT "iam_policy_attachments_policy_fk" FOREIGN KEY ("policy_id","organization_id") REFERENCES "iam_policies"("id","organization_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "iam_policy_attachments" ADD CONSTRAINT "iam_policy_attachments_group_fk" FOREIGN KEY ("principal_group_id","organization_id") REFERENCES "iam_groups"("id","organization_id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policy_attachments" ADD CONSTRAINT "iam_policy_attachments_member_fk" FOREIGN KEY ("organization_id","principal_user_id") REFERENCES "organization_members"("organization_id","user_id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "iam_policy_versions" ADD CONSTRAINT "iam_policy_versions_policy_id_iam_policies_id_fkey" FOREIGN KEY ("policy_id") REFERENCES "iam_policies"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "iam_policy_versions" ADD CONSTRAINT "iam_policy_versions_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "service_grants" ADD CONSTRAINT "service_grants_service_services_key_fkey" FOREIGN KEY ("service") REFERENCES "services"("key") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "service_grants" ADD CONSTRAINT "service_grants_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "service_grants" ADD CONSTRAINT "service_grants_revoked_by_user_id_user_id_fkey" FOREIGN KEY ("revoked_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "service_grants" ADD CONSTRAINT "service_grants_membership_fk" FOREIGN KEY ("organization_id","user_id") REFERENCES "organization_members"("organization_id","user_id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "services" ADD CONSTRAINT "services_owner_user_id_user_id_fkey" FOREIGN KEY ("owner_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_client_id_oauth_client_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_client"("client_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_session_id_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "session"("id") ON DELETE SET NULL;--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_access_token" ADD CONSTRAINT "oauth_access_token_refresh_id_oauth_refresh_token_id_fkey" FOREIGN KEY ("refresh_id") REFERENCES "oauth_refresh_token"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_authorization_contexts" ADD CONSTRAINT "oauth_authorization_contexts_session_id_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "session"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_authorization_contexts" ADD CONSTRAINT "oauth_authorization_contexts_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_authorization_contexts" ADD CONSTRAINT "oauth_authorization_contexts_t7aBgg5alLew_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_client"("client_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_authorization_contexts" ADD CONSTRAINT "oauth_authorization_contexts_3CDzW4Zq1whf_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_client" ADD CONSTRAINT "oauth_client_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE SET NULL;--> statement-breakpoint
ALTER TABLE "oauth_client_resource" ADD CONSTRAINT "oauth_client_resource_client_id_oauth_client_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_client"("client_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_client_resource" ADD CONSTRAINT "oauth_client_resource_dn2L1gs9Dolm_fkey" FOREIGN KEY ("resource_id") REFERENCES "oauth_resource"("identifier") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_consent" ADD CONSTRAINT "oauth_consent_client_id_oauth_client_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_client"("client_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_consent" ADD CONSTRAINT "oauth_consent_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_refresh_token" ADD CONSTRAINT "oauth_refresh_token_client_id_oauth_client_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_client"("client_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_refresh_token" ADD CONSTRAINT "oauth_refresh_token_session_id_session_id_fkey" FOREIGN KEY ("session_id") REFERENCES "session"("id") ON DELETE SET NULL;--> statement-breakpoint
ALTER TABLE "oauth_refresh_token" ADD CONSTRAINT "oauth_refresh_token_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_token_revocations" ADD CONSTRAINT "oauth_token_revocations_client_id_oauth_client_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_client"("client_id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "oauth_token_revocations" ADD CONSTRAINT "oauth_token_revocations_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "invitations" ADD CONSTRAINT "invitations_organization_id_organizations_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "invitations" ADD CONSTRAINT "invitations_invited_by_user_id_user_id_fkey" FOREIGN KEY ("invited_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "invitations" ADD CONSTRAINT "invitations_accepted_user_id_user_id_fkey" FOREIGN KEY ("accepted_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "mfa_enrollments" ADD CONSTRAINT "mfa_enrollments_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "organization_members" ADD CONSTRAINT "organization_members_organization_id_organizations_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "organization_members" ADD CONSTRAINT "organization_members_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE RESTRICT;--> statement-breakpoint
ALTER TABLE "password_reset_requests" ADD CONSTRAINT "password_reset_requests_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "platform_role_assignments" ADD CONSTRAINT "platform_role_assignments_user_id_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user"("id") ON DELETE CASCADE;--> statement-breakpoint
ALTER TABLE "platform_role_assignments" ADD CONSTRAINT "platform_role_assignments_created_by_user_id_user_id_fkey" FOREIGN KEY ("created_by_user_id") REFERENCES "user"("id") ON DELETE RESTRICT;