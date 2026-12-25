-- Operator rollback only, never applied automatically. Revocations without a session are dropped
-- first; they expire within 15 minutes anyway.
DELETE FROM "oauth_token_revocations" WHERE "session_id" IS NULL;
ALTER TABLE "oauth_token_revocations" ALTER COLUMN "session_id" SET NOT NULL;
-- Lets the migrator apply this migration again.
DELETE FROM drizzle.__drizzle_migrations WHERE name = '20261225104631_offline_revocations';
