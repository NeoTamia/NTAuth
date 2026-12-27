ALTER TABLE "mfa_enrollments" ADD COLUMN "failed_attempts" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "mfa_enrollments" ADD COLUMN "locked_until" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "mfa_enrollments" ADD CONSTRAINT "mfa_failed_attempts_check" CHECK ("mfa_enrollments"."failed_attempts" >= 0);