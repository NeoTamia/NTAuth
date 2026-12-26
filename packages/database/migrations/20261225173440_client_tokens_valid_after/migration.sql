-- Lower bound of the `iat` of the client's access tokens (NTAUTH-140): set at each disabling, so a
-- token issued before it stays refused once the client is enabled again.
ALTER TABLE "oauth_client" ADD COLUMN "tokens_valid_after" timestamp with time zone;
--> statement-breakpoint
-- A client disabled before this release: no token can have been issued since, so now() is safe.
UPDATE "oauth_client" SET "tokens_valid_after" = now() WHERE "disabled" IS TRUE;
