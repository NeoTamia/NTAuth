-- Operator rollback only, never applied automatically. The previous release never reads the column.
ALTER TABLE "user" DROP COLUMN "auth_generation";
-- Lets the migrator apply this migration again.
DELETE FROM drizzle.__drizzle_migrations WHERE name = '20261225133956_auth_generation';
