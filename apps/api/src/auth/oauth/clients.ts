// OAuth client administration (spec 1.5, SEC-34): platform administrators only, every change
// audited. Creation goes through Better Auth's admin endpoint (row shape, secret generation, resource
// link); updates and secret rotation write the row directly, because Better Auth only lets the
// creating user change a client.
import type { OAuthClient } from "@neotamia/ntauth-contracts";
import { DomainError, recordAudit, schema, withTransaction } from "@neotamia/ntauth-database";
import {
  findOAuthClient,
  oauthClientExists,
  setOAuthClientService,
  type OAuthClientRecord,
} from "@neotamia/ntauth-database/repositories/oauth";
import { audienceForService } from "@neotamia/permissions";
import { eq, sql } from "drizzle-orm";
import { adminClientScope } from "./admin-scope";
import { oauthProviderApi } from "./provider-api";
import { generateClientSecret, storeClientSecretHash } from "./better-auth-internals";
import { OAUTH_GRANT_TYPES } from "./config";
import type { OAuthRuntime } from "./context";
import { redirectUriIssues } from "./redirect-uris";

export interface CreateClientInput {
  clientId: string;
  name: string;
  type: "public" | "confidential";
  service: string;
  redirectUris: string[];
  postLogoutRedirectUris?: string[] | undefined;
  scopes: string[];
  skipConsent?: boolean | undefined;
  uri?: string | undefined;
  icon?: string | undefined;
}

export interface UpdateClientInput {
  name?: string | undefined;
  redirectUris?: string[] | undefined;
  postLogoutRedirectUris?: string[] | undefined;
  scopes?: string[] | undefined;
  skipConsent?: boolean | undefined;
  uri?: string | undefined;
  icon?: string | undefined;
  disabled?: boolean | undefined;
}

function assertValidUris(input: {
  redirectUris?: string[] | undefined;
  postLogoutRedirectUris?: string[] | undefined;
}) {
  const issues = [
    ...redirectUriIssues("redirectUris", input.redirectUris ?? []),
    ...redirectUriIssues("postLogoutRedirectUris", input.postLogoutRedirectUris ?? []),
  ];
  if (issues.length > 0) throw new DomainError("VALIDATION_ERROR", { issues });
}

export function toClientContract(record: OAuthClientRecord): OAuthClient {
  const service = record.service ?? "";
  return {
    clientId: record.clientId,
    name: record.name ?? record.clientId,
    type: record.confidential ? "confidential" : "public",
    service,
    audience: audienceForService(service) ?? "",
    redirectUris: record.redirectUris,
    postLogoutRedirectUris: record.postLogoutRedirectUris,
    scopes: record.scopes as OAuthClient["scopes"],
    skipConsent: record.skipConsent,
    disabled: record.disabled,
    uri: record.uri,
    icon: record.icon,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

async function requireClient(runtime: OAuthRuntime, clientId: string): Promise<OAuthClientRecord> {
  const record = await findOAuthClient(runtime.db, clientId);
  if (!record) throw new DomainError("NOT_FOUND");
  return record;
}

export async function createClient(
  runtime: OAuthRuntime,
  request: Request,
  actorUserId: string,
  requestId: string,
  input: CreateClientInput
): Promise<{ client: OAuthClient; clientSecret: string | null }> {
  assertValidUris(input);
  const audience = audienceForService(input.service);
  const service = await runtime.db.execute<{ key: string }>(sql`select key from services where key = ${input.service}`);
  if (!audience || service.length === 0) {
    throw new DomainError("VALIDATION_ERROR", {
      issues: [{ path: "/service", code: "service", message: "Unknown service or service without audience" }],
    });
  }
  if (await oauthClientExists(runtime.db, input.clientId)) throw new DomainError("OAUTH_CLIENT_EXISTS");
  const created = await adminClientScope.run({ clientId: input.clientId }, () =>
    oauthProviderApi(runtime.auth).adminCreateOAuthClient({
      headers: request.headers,
      body: {
        client_name: input.name,
        redirect_uris: input.redirectUris,
        ...(input.postLogoutRedirectUris?.length ? { post_logout_redirect_uris: input.postLogoutRedirectUris } : {}),
        scope: input.scopes.join(" "),
        token_endpoint_auth_method: input.type === "public" ? "none" : "client_secret_basic",
        grant_types: [...OAUTH_GRANT_TYPES],
        response_types: ["code"],
        application_type: "web",
        require_pkce: true,
        enable_end_session: true,
        skip_consent: input.skipConsent ?? false,
        resources: [audience],
        ...(input.uri ? { client_uri: input.uri } : {}),
        ...(input.icon ? { logo_uri: input.icon } : {}),
      },
    })
  );
  const clientSecret = created.client_secret ?? null;
  await withTransaction(runtime.db, async tx => {
    await setOAuthClientService(tx, input.clientId, input.service);
    await recordAudit(tx, {
      action: "oauth.client.created",
      outcome: "success",
      actor: { type: "user", userId: actorUserId },
      requestId,
      resourceType: "oauth_client",
      resourceId: input.clientId,
      service: input.service,
      metadata: { type: input.type, redirectUriCount: input.redirectUris.length },
    });
  });
  return { client: toClientContract(await requireClient(runtime, input.clientId)), clientSecret };
}

export async function updateClient(
  runtime: OAuthRuntime,
  actorUserId: string,
  requestId: string,
  clientId: string,
  input: UpdateClientInput
): Promise<OAuthClient> {
  const current = await requireClient(runtime, clientId);
  assertValidUris(input);
  const set: Partial<typeof schema.oauthClient.$inferInsert> = { updatedAt: runtime.clock.now() };
  if (input.name !== undefined) set.name = input.name;
  if (input.redirectUris !== undefined) set.redirectUris = input.redirectUris;
  if (input.postLogoutRedirectUris !== undefined) set.postLogoutRedirectUris = input.postLogoutRedirectUris;
  if (input.scopes !== undefined) set.scopes = input.scopes;
  if (input.skipConsent !== undefined) set.skipConsent = input.skipConsent;
  if (input.uri !== undefined) set.uri = input.uri;
  if (input.icon !== undefined) set.icon = input.icon;
  if (input.disabled !== undefined) set.disabled = input.disabled;
  const disabling = input.disabled === true && !current.disabled;
  // NTAUTH-140: the verifier refuses any access token issued before this instant, so enabling the
  // client again later revives none of the tokens issued until now.
  if (disabling) set.tokensValidAfter = set.updatedAt;
  const fields = Object.keys(input)
    .filter(key => input[key as keyof UpdateClientInput] !== undefined)
    .toSorted()
    .join(",");
  let revokedRefreshTokens = 0;
  await withTransaction(runtime.db, async tx => {
    // The client row first: a token request in flight waits on it, then sees the client disabled.
    await tx.update(schema.oauthClient).set(set).where(eq(schema.oauthClient.clientId, clientId));
    if (disabling) {
      // V2-12 (docs/v2/l4-oauth.md: a disabled client ends its families): re-enabling the client
      // later must not revive them. Access tokens stop at the verifier, which reads `disabled` and,
      // once the client is enabled again, `tokens_valid_after`.
      const now = runtime.clock.now();
      const revoked = await tx.execute<{ id: string }>(sql`
        update oauth_refresh_token set revoked = ${now} where client_id = ${clientId} and revoked is null returning id
      `);
      revokedRefreshTokens = revoked.length;
      await tx.execute(
        sql`update oauth_access_token set revoked = ${now} where client_id = ${clientId} and revoked is null`
      );
    }
    await recordAudit(tx, {
      action: "oauth.client.updated",
      outcome: "success",
      actor: { type: "user", userId: actorUserId },
      requestId,
      resourceType: "oauth_client",
      resourceId: clientId,
      service: current.service,
      metadata: {
        fields,
        disabled: input.disabled ?? current.disabled,
        ...(disabling ? { revokedRefreshTokens } : {}),
      },
    });
  });
  return toClientContract(await requireClient(runtime, clientId));
}

export async function rotateClientSecret(
  runtime: OAuthRuntime,
  actorUserId: string,
  requestId: string,
  clientId: string
): Promise<{ clientId: string; clientSecret: string }> {
  const current = await requireClient(runtime, clientId);
  if (!current.confidential) {
    throw new DomainError("VALIDATION_ERROR", {
      issues: [{ path: "/clientId", code: "client_type", message: "Only confidential clients have a secret" }],
    });
  }
  const secret = generateClientSecret();
  await withTransaction(runtime.db, async tx => {
    await storeClientSecretHash(tx, clientId, secret.stored, runtime.clock.now());
    await recordAudit(tx, {
      action: "oauth.client.secret_rotated",
      outcome: "success",
      actor: { type: "user", userId: actorUserId },
      requestId,
      resourceType: "oauth_client",
      resourceId: clientId,
      service: current.service,
    });
  });
  return { clientId, clientSecret: secret.presented };
}

export { requireClient };
