-- Revocation generation of a user (V2-04): every revocation of the user's refresh tokens bumps it first,
-- and a refresh rotation in flight compares it to drop a token minted across a revocation.
ALTER TABLE "user" ADD COLUMN "auth_generation" integer DEFAULT 0 NOT NULL;
