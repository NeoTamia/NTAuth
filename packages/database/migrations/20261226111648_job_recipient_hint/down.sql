-- Operator rollback only, never applied automatically. The previous release never reads the column.
ALTER TABLE "jobs" DROP CONSTRAINT "jobs_recipient_hint_check";
ALTER TABLE "jobs" DROP COLUMN "recipient_hint";
-- Lets the migrator apply this migration again.
DELETE FROM drizzle.__drizzle_migrations WHERE name = '20261226111648_job_recipient_hint';
