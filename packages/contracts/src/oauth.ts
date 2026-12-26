// Owned by lot L4 after the socle (spec 3.1).
import { Type, type Static, type StaticDecode } from "typebox";
import {
  DateTimeSchema,
  DisplayNameSchema,
  PageOf,
  ServiceKeySchema,
  SlugSchema,
  UserIdSchema,
  UuidSchema,
} from "./common";
import { OrganizationRoleSchema } from "./enums";
import type { OAuthScope as OAuthScopeOfPermissions } from "@neotamia/permissions";

export const OAuthScopeSchema = Type.Union([
  Type.Literal("openid"),
  Type.Literal("profile"),
  Type.Literal("email"),
  Type.Literal("offline_access"),
  Type.Literal("ntscout:access"),
]);
const RedirectUri = Type.String({ maxLength: 2048, format: "uri" });
const ClientId = Type.String({ minLength: 1, maxLength: 128 });
const ClientType = Type.Union([Type.Literal("public"), Type.Literal("confidential")]);
const NullableUri = Type.Union([Type.String({ maxLength: 2048, format: "uri" }), Type.Null()]);

export const OAuthClientSchema = Type.Object(
  {
    clientId: ClientId,
    name: DisplayNameSchema,
    type: ClientType,
    service: ServiceKeySchema,
    audience: Type.String({ maxLength: 255 }),
    redirectUris: Type.Array(RedirectUri, { minItems: 1, maxItems: 20 }),
    postLogoutRedirectUris: Type.Array(RedirectUri, { maxItems: 20 }),
    scopes: Type.Array(OAuthScopeSchema, { maxItems: 16 }),
    skipConsent: Type.Boolean(),
    disabled: Type.Boolean(),
    uri: NullableUri,
    icon: NullableUri,
    createdAt: DateTimeSchema,
    updatedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);

const ClientWritableProperties = {
  name: DisplayNameSchema,
  redirectUris: Type.Array(RedirectUri, { minItems: 1, maxItems: 20 }),
  postLogoutRedirectUris: Type.Optional(Type.Array(RedirectUri, { maxItems: 20 })),
  scopes: Type.Array(OAuthScopeSchema, { minItems: 1, maxItems: 16 }),
  skipConsent: Type.Optional(Type.Boolean()),
  uri: Type.Optional(Type.String({ maxLength: 2048, format: "uri" })),
  icon: Type.Optional(Type.String({ maxLength: 2048, format: "uri" })),
};
export const CreateOAuthClientSchema = Type.Object(
  {
    clientId: Type.String({ pattern: "^[a-z][a-z0-9-]{1,62}$" }),
    type: ClientType,
    service: ServiceKeySchema,
    ...ClientWritableProperties,
  },
  { additionalProperties: false }
);
/** Every writable property of a client except its identity (clientId, type, service). */
export const UpdateOAuthClientSchema = Type.Object(
  {
    name: Type.Optional(ClientWritableProperties.name),
    redirectUris: Type.Optional(ClientWritableProperties.redirectUris),
    postLogoutRedirectUris: ClientWritableProperties.postLogoutRedirectUris,
    scopes: Type.Optional(ClientWritableProperties.scopes),
    skipConsent: ClientWritableProperties.skipConsent,
    uri: ClientWritableProperties.uri,
    icon: ClientWritableProperties.icon,
    disabled: Type.Optional(Type.Boolean()),
  },
  { additionalProperties: false, minProperties: 1 }
);
/** Returned once, when a confidential client is created and when its secret rotates. */
export const OAuthClientSecretSchema = Type.Object(
  { clientId: ClientId, clientSecret: Type.String({ pattern: "^ntauth_client_", maxLength: 256 }) },
  { additionalProperties: false }
);
export const PublicOAuthClientSchema = Type.Object(
  {
    clientId: ClientId,
    name: Type.String({ maxLength: 160 }),
    uri: Type.Union([Type.String({ maxLength: 2048 }), Type.Null()]),
    icon: Type.Union([Type.String({ maxLength: 2048 }), Type.Null()]),
  },
  { additionalProperties: false }
);
export const OAuthClientParamsSchema = Type.Object({ clientId: ClientId }, { additionalProperties: false });

/** `oauthQuery` is the signed request the page received (including `sig`), passed on unchanged. */
export const AuthorizationContextRequestSchema = Type.Object(
  { oauthQuery: Type.String({ minLength: 1, maxLength: 8192 }) },
  { additionalProperties: false }
);
export const AuthorizationContextSchema = Type.Object(
  {
    client: PublicOAuthClientSchema,
    scopes: Type.Array(
      Type.Object(
        { scope: OAuthScopeSchema, description: Type.String({ maxLength: 256 }) },
        { additionalProperties: false }
      ),
      { maxItems: 16 }
    ),
    organizations: Type.Array(
      Type.Object(
        { id: UuidSchema, name: Type.String({ maxLength: 160 }), slug: SlugSchema, role: OrganizationRoleSchema },
        { additionalProperties: false }
      ),
      { maxItems: 500 }
    ),
    preselectedOrganizationId: Type.Union([UuidSchema, Type.Null()]),
    selectedOrganization: Type.Union([
      Type.Object({ id: UuidSchema, name: Type.String({ maxLength: 160 }) }, { additionalProperties: false }),
      Type.Null(),
    ]),
  },
  { additionalProperties: false }
);
export const OrganizationSelectionSchema = Type.Object(
  { oauthQuery: Type.String({ minLength: 1, maxLength: 8192 }), organizationId: UuidSchema },
  { additionalProperties: false }
);
/** NTAuth relative URL or a registered redirect URI of the client, never an arbitrary URL. */
export const OAuthContinuationSchema = Type.Object(
  { redirectTo: Type.String({ maxLength: 4096 }) },
  { additionalProperties: false }
);

export const SigningKeySchema = Type.Object(
  {
    kid: Type.String({ maxLength: 128 }),
    alg: Type.Literal("ES256"),
    createdAt: DateTimeSchema,
    expiresAt: Type.Union([DateTimeSchema, Type.Null()]),
    active: Type.Boolean(),
  },
  { additionalProperties: false }
);
export const RotateSigningKeySchema = Type.Object(
  { reason: Type.Union([Type.Literal("emergency"), Type.Literal("scheduled")]) },
  { additionalProperties: false }
);
export const RotatedSigningKeySchema = Type.Object(
  {
    previousKid: Type.Union([Type.String({ maxLength: 128 }), Type.Null()]),
    currentKid: Type.String({ maxLength: 128 }),
  },
  { additionalProperties: false }
);

/** Additive (L4): collections and creation answers of the administration endpoints. */
export const OAuthClientPageSchema = PageOf(OAuthClientSchema);
export const SigningKeyPageSchema = PageOf(SigningKeySchema);
/** Creation answer: the secret of a confidential client is shown here once, never again. */
export const CreatedOAuthClientSchema = Type.Object(
  {
    client: OAuthClientSchema,
    clientSecret: Type.Union([Type.String({ pattern: "^ntauth_client_", maxLength: 256 }), Type.Null()]),
  },
  { additionalProperties: false }
);

/**
 * Additive (NTAUTH-138): an application the signed-in user authorized, one per client and
 * organization (D9). `lastUsedAt` is the last token issued or refreshed for that pair, if any.
 */
export const OAuthConsentSchema = Type.Object(
  {
    id: Type.String({ minLength: 1, maxLength: 128 }),
    client: PublicOAuthClientSchema,
    organization: Type.Union([
      Type.Object({ id: UuidSchema, name: Type.String({ maxLength: 160 }) }, { additionalProperties: false }),
      Type.Null(),
    ]),
    scopes: Type.Array(OAuthScopeSchema, { maxItems: 16 }),
    createdAt: DateTimeSchema,
    lastUsedAt: Type.Union([DateTimeSchema, Type.Null()]),
  },
  { additionalProperties: false }
);
export const OAuthConsentPageSchema = PageOf(OAuthConsentSchema);
export const OAuthConsentParamsSchema = Type.Object(
  { consentId: Type.String({ minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9_-]+$" }) },
  { additionalProperties: false }
);

/** Access token claims (SEC-19: no `policies_etag`, decision D2). */
export const AccessTokenClaimsSchema = Type.Object(
  {
    iss: Type.String(),
    sub: UserIdSchema,
    aud: Type.Union([Type.String(), Type.Array(Type.String(), { minItems: 1, maxItems: 8 })]),
    azp: Type.String(),
    /** Issued by Better Auth 1.7.32: same value as `azp`. */
    client_id: Type.String(),
    exp: Type.Integer(),
    iat: Type.Integer(),
    /**
     * NTAuth session of the authorization. Absent from a token refreshed through `offline_access`
     * once that session has ended (sign-out, revocation or expiry): the refresh family outlives it.
     */
    sid: Type.Optional(Type.String({ minLength: 1 })),
    /** 32-character random string generated by Better Auth, not a UUID. */
    jti: Type.String({ minLength: 16, maxLength: 128 }),
    organization_id: UuidSchema,
    service: ServiceKeySchema,
    scope: Type.String(),
  },
  { additionalProperties: false }
);

// Declared once, in @neotamia/permissions (the API's declaration bundle refuses two `OAuthScope`);
// the schema above must list exactly the same scopes.
export type { OAuthScope } from "@neotamia/permissions";
type SameScopes<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const scopesMatch: SameScopes<Static<typeof OAuthScopeSchema>, OAuthScopeOfPermissions> = true;
void scopesMatch;
export type OAuthClient = StaticDecode<typeof OAuthClientSchema>;
export type PublicOAuthClient = Static<typeof PublicOAuthClientSchema>;
export type AuthorizationContext = Static<typeof AuthorizationContextSchema>;
export type SigningKey = StaticDecode<typeof SigningKeySchema>;
export type OAuthConsent = StaticDecode<typeof OAuthConsentSchema>;
export type AccessTokenClaims = Static<typeof AccessTokenClaimsSchema>;
export type OAuthUserId = Static<typeof UserIdSchema>;
