ALTER TABLE "mfa_enrollments" DROP CONSTRAINT IF EXISTS "mfa_failed_attempts_check";--> statement-breakpoint
ALTER TABLE "mfa_enrollments" DROP COLUMN IF EXISTS "locked_until";--> statement-breakpoint
ALTER TABLE "mfa_enrollments" DROP COLUMN IF EXISTS "failed_attempts";