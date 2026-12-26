// `bun packages/database/src/seed-ntscout.ts` (P1): creates, idempotently, the `ntscout` IAM service
// and the public NTScout OAuth client with its exact redirect URIs and its resource link. Better Auth
// 1.7 only creates clients through a session (S0), so the seed writes the same rows its admin
// endpoint writes; apps/api/tests/integration/oauth/seed.integration.test.ts compares both and runs
// the full P7 flow on the seeded client.
import { NTSCOUT_AUDIENCE, NTSCOUT_SERVICE, OAUTH_SCOPES } from "@neotamia/permissions";
import { and, asc, eq } from "drizzle-orm";
import { createDatabase, type Database } from "./client";
import { services } from "./schema/iam";
import { oauthClient, oauthClientResource, oauthResource } from "./schema/oauth";
import { platformRoleAssignments } from "./schema/organizations";

export const NTSCOUT_CLIENT_ID = "ntscout";

export interface SeedNtscoutInput {
  redirectUris: readonly string[];
  postLogoutRedirectUris: readonly string[];
  /** Owner of the service; the first platform administrator by default. */
  ownerUserId?: string;
}

export interface SeedNtscoutResult {
  serviceCreated: boolean;
  clientCreated: boolean;
  clientUpdated: boolean;
}

function assertUris(name: string, uris: readonly string[]): void {
  for (const value of uris) {
    const url = URL.parse(value);
    if (!url || url.protocol !== "https:" || url.href !== value || value.includes("#") || value.includes("*")) {
      throw new Error(`${name} must contain normalized absolute https URIs without fragment or wildcard`);
    }
  }
}

export async function seedNtscout(db: Database, input: SeedNtscoutInput): Promise<SeedNtscoutResult> {
  if (input.redirectUris.length === 0) throw new Error("NTSCOUT_REDIRECT_URIS must contain at least one URI");
  assertUris("NTSCOUT_REDIRECT_URIS", input.redirectUris);
  assertUris("NTSCOUT_POST_LOGOUT_REDIRECT_URIS", input.postLogoutRedirectUris);
  return db.transaction(async tx => {
    const ownerUserId =
      input.ownerUserId ??
      (
        await tx
          .select({ userId: platformRoleAssignments.userId })
          .from(platformRoleAssignments)
          .where(eq(platformRoleAssignments.role, "platform_admin"))
          .orderBy(asc(platformRoleAssignments.createdAt))
          .limit(1)
      )[0]?.userId;
    if (!ownerUserId) throw new Error("No platform administrator: run db:bootstrap-admin first");

    const service = await tx
      .insert(services)
      .values({ key: NTSCOUT_SERVICE, name: "NTScout", ownerUserId })
      .onConflictDoNothing({ target: services.key })
      .returning({ key: services.key });

    await tx
      .insert(oauthResource)
      .values({ id: crypto.randomUUID(), identifier: NTSCOUT_AUDIENCE, name: "NTScout" })
      .onConflictDoNothing({ target: oauthResource.identifier });

    const now = new Date();
    const uris = {
      redirectUris: [...input.redirectUris],
      postLogoutRedirectUris: input.postLogoutRedirectUris.length > 0 ? [...input.postLogoutRedirectUris] : null,
    };
    const created = await tx
      .insert(oauthClient)
      .values({
        id: crypto.randomUUID(),
        clientId: NTSCOUT_CLIENT_ID,
        clientSecret: null,
        disabled: false,
        skipConsent: false,
        enableEndSession: true,
        scopes: [...OAUTH_SCOPES],
        clientCredentialsScopes: [],
        userId: ownerUserId,
        name: "NTScout",
        ...uris,
        tokenEndpointAuthMethod: "none",
        applicationType: "web",
        grantTypes: ["authorization_code", "refresh_token"],
        responseTypes: ["code"],
        requirePKCE: true,
        dpopBoundAccessTokens: false,
        referenceId: NTSCOUT_SERVICE,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoNothing({ target: oauthClient.clientId })
      .returning({ id: oauthClient.id });

    let clientUpdated = false;
    if (created.length === 0) {
      // Re-running the seed keeps the client, its consents and tokens; only the URIs follow the environment.
      const updated = await tx
        .update(oauthClient)
        .set({ ...uris, updatedAt: now })
        .where(and(eq(oauthClient.clientId, NTSCOUT_CLIENT_ID), eq(oauthClient.referenceId, NTSCOUT_SERVICE)))
        .returning({ id: oauthClient.id });
      if (updated.length === 0) throw new Error("A client named ntscout exists for another service");
      clientUpdated = true;
    }

    await tx
      .insert(oauthClientResource)
      .values({ id: crypto.randomUUID(), clientId: NTSCOUT_CLIENT_ID, resourceId: NTSCOUT_AUDIENCE })
      .onConflictDoNothing({ target: [oauthClientResource.clientId, oauthClientResource.resourceId] });

    return { serviceCreated: service.length > 0, clientCreated: created.length > 0, clientUpdated };
  });
}

function listFromEnv(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map(entry => entry.trim())
    .filter(Boolean);
}

if (import.meta.main) {
  // Production passes secrets as files (compose.production.yaml): DATABASE_URL_FILE first.
  const file = process.env.DATABASE_URL_FILE;
  const databaseUrl = file ? (await Bun.file(file).text()).trim() : process.env.DATABASE_URL;
  if (!databaseUrl) throw new Error("DATABASE_URL or DATABASE_URL_FILE is required");
  const { client, db } = createDatabase(databaseUrl, { max: 1 });
  try {
    const result = await seedNtscout(db, {
      redirectUris: listFromEnv(process.env.NTSCOUT_REDIRECT_URIS),
      postLogoutRedirectUris: listFromEnv(process.env.NTSCOUT_POST_LOGOUT_REDIRECT_URIS),
    });
    console.info(
      result.clientCreated ? "NTScout service and client created" : "NTScout client already present, URIs updated"
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Seed failed");
    process.exitCode = 1;
  } finally {
    await client.end({ timeout: 5 });
  }
}
