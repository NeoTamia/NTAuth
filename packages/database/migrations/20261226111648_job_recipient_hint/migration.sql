-- Masked recipient of an email job (NTAUTH-144): kept once the encrypted payload is cleared, for the
-- platform administrators' diagnosis of failed emails. Existing jobs keep null; the previous release
-- never writes the column, so its inserts stay valid.
ALTER TABLE "jobs" ADD COLUMN "recipient_hint" varchar(320);--> statement-breakpoint
-- Only an initial and the domain: a full address in clear is refused by the database itself.
ALTER TABLE "jobs" ADD CONSTRAINT "jobs_recipient_hint_check" CHECK ("recipient_hint" is null or "recipient_hint" ~ '^([^@]?•••@[^@]+|•••)$');
