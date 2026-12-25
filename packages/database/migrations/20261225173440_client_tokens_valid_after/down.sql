-- Operator rollback only, never applied automatically. The previous release never reads the column.
ALTER TABLE "oauth_client" DROP COLUMN "tokens_valid_after";
-- Lets the migrator apply this migration again.
DELETE FROM drizzle.__drizzle_migrations WHERE name = '20261225173440_client_tokens_valid_after';
