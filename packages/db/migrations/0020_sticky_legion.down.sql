DROP INDEX IF EXISTS "oauth_resources_identifier_idx";--> statement-breakpoint
DROP INDEX IF EXISTS "oauth_client_resources_resource_id_idx";--> statement-breakpoint
DROP INDEX IF EXISTS "oauth_client_resources_client_id_idx";--> statement-breakpoint
ALTER TABLE "oauth_client_resources" DROP CONSTRAINT IF EXISTS "oauth_client_resources_resource_id_oauth_resources_identifier_fk";--> statement-breakpoint
ALTER TABLE "oauth_client_resources" DROP CONSTRAINT IF EXISTS "oauth_client_resources_client_id_oauth_clients_client_id_fk";--> statement-breakpoint
DROP TABLE IF EXISTS "oauth_resources";--> statement-breakpoint
DROP TABLE IF EXISTS "oauth_client_resources";
