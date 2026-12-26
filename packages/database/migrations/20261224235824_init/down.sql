-- Operator rollback only, never applied automatically: drops every table of the initial schema.
-- Apply the down.sql of every later migration first, newest first.
DROP TABLE IF EXISTS "audit_events" CASCADE;
DROP TABLE IF EXISTS "account" CASCADE;
DROP TABLE IF EXISTS "jwks" CASCADE;
DROP TABLE IF EXISTS "session" CASCADE;
DROP TABLE IF EXISTS "user" CASCADE;
DROP TABLE IF EXISTS "verification" CASCADE;
DROP TABLE IF EXISTS "iam_catalog_entries" CASCADE;
DROP TABLE IF EXISTS "iam_group_members" CASCADE;
DROP TABLE IF EXISTS "iam_groups" CASCADE;
DROP TABLE IF EXISTS "iam_policies" CASCADE;
DROP TABLE IF EXISTS "iam_policy_attachments" CASCADE;
DROP TABLE IF EXISTS "iam_policy_versions" CASCADE;
DROP TABLE IF EXISTS "service_grants" CASCADE;
DROP TABLE IF EXISTS "services" CASCADE;
DROP TABLE IF EXISTS "jobs" CASCADE;
DROP TABLE IF EXISTS "oauth_access_token" CASCADE;
DROP TABLE IF EXISTS "oauth_authorization_contexts" CASCADE;
DROP TABLE IF EXISTS "oauth_client" CASCADE;
DROP TABLE IF EXISTS "oauth_client_assertion" CASCADE;
DROP TABLE IF EXISTS "oauth_client_resource" CASCADE;
DROP TABLE IF EXISTS "oauth_consent" CASCADE;
DROP TABLE IF EXISTS "oauth_refresh_token" CASCADE;
DROP TABLE IF EXISTS "oauth_resource" CASCADE;
DROP TABLE IF EXISTS "oauth_token_revocations" CASCADE;
DROP TABLE IF EXISTS "invitations" CASCADE;
DROP TABLE IF EXISTS "mfa_enrollments" CASCADE;
DROP TABLE IF EXISTS "organization_members" CASCADE;
DROP TABLE IF EXISTS "organizations" CASCADE;
DROP TABLE IF EXISTS "password_reset_requests" CASCADE;
DROP TABLE IF EXISTS "platform_role_assignments" CASCADE;
-- Lets the migrator apply this migration again.
DELETE FROM drizzle.__drizzle_migrations WHERE name = '20261224235824_init';
