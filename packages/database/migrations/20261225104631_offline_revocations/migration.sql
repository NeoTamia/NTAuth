-- An access token refreshed through offline_access after its session ended carries no `sid`: its
-- `jti` revocation has no session to record (docs/v2/l4-oauth.md).
ALTER TABLE "oauth_token_revocations" ALTER COLUMN "session_id" DROP NOT NULL;
