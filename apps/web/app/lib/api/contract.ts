// Types the pages share around the Eden client of packages/api-client: its call result, cursor
// pages, list queries, and the few response shapes whose schemas export no static type (apps/web
// cannot import typebox). Routes themselves are typed by Eden from the API's `App`.
import type {
  AuditEvent,
  CatalogEntry,
  Invitation,
  Member,
  MembershipStatus,
  OAuthClient,
  OAuthScope,
  OrganizationRole,
  OrganizationStatus,
  PlatformRole,
  Policy,
  Principal,
  ServiceGrant,
  UserStatus,
} from "@neotamia/ntauth-contracts";

/**
 * What an Eden call resolves to: `data` on success, `error` (status and decoded body) otherwise. The
 * error stays `unknown`: the App type lists only the failures a route documents itself, while any
 * call may answer any problem of the catalogue (docs/v2/app-type.md). `toApiError` reads it.
 */
export interface ApiResult<T> {
  data: T | null;
  error: { status: unknown; value: unknown } | null;
  response?: Response;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

interface CursorQuery {
  cursor?: string;
  limit?: number;
}

export interface OrganizationListQuery extends CursorQuery {
  query?: string;
  status?: OrganizationStatus;
}
export interface MemberQuery extends CursorQuery {
  role?: OrganizationRole;
  status?: MembershipStatus;
  query?: string;
}
export interface InvitationQuery extends CursorQuery {
  status?: Invitation["status"];
}
export interface UserListQuery extends CursorQuery {
  query?: string;
  status?: UserStatus;
  platformRole?: PlatformRole;
}
/** Wire form of the audit filters: timestamps travel as ISO 8601 strings. */
export interface AuditListQuery extends CursorQuery {
  organizationId?: string;
  service?: string;
  actorUserId?: string;
  action?: string;
  outcome?: AuditEvent["outcome"];
  from?: string;
  to?: string;
}
export interface ServiceGrantQuery extends CursorQuery {
  service?: string;
  status?: ServiceGrant["status"];
  userId?: string;
}
export interface PolicyListQuery extends CursorQuery {
  service?: string;
  status?: Policy["status"];
}
export interface CatalogQuery extends CursorQuery {
  kind?: CatalogEntry["kind"];
  status?: CatalogEntry["status"];
}

// Mirrors of contract schemas whose static type the contracts do not export. apps/web cannot import
// typebox itself (not one of its dependencies), so these follow the schemas by hand: AuditScopesSchema,
// AttachmentSchema, PolicyValidationResultSchema, RotatedSigningKeySchema, OAuthClientSecretSchema,
// AcceptedInvitationSchema and the request bodies below.
export interface AuditScopes {
  platform: boolean;
  organizations: { id: string; name: string }[];
  services: string[];
}
export interface Attachment {
  id: string;
  policyId: string;
  principal: Principal;
  principalLabel: string;
  createdBy: string;
  createdAt: Date;
}
export interface PolicyValidationResult {
  valid: boolean;
  issues: { path: string; code: string; message: string }[];
}
export interface RotatedSigningKey {
  previousKid: string | null;
  currentKid: string;
}
export interface OAuthClientSecret {
  clientId: string;
  clientSecret: string;
}
export interface AcceptedInvitation {
  organizationId: string;
  next: "/sign-in";
}
export type ServiceStatus = "active" | "inactive";
export interface CreateServiceBody {
  key: string;
  name: string;
  ownerUserId: string;
}
export interface UpdateServiceBody {
  name?: string;
  status?: ServiceStatus;
  ownerUserId?: string;
}
export interface CreateCatalogEntryBody {
  kind: CatalogEntry["kind"];
  identifier: string;
  description?: string;
}
export interface UpdateCatalogEntryBody {
  description?: string;
  status?: ServiceStatus;
}
export interface OAuthClientWritable {
  name: string;
  redirectUris: string[];
  postLogoutRedirectUris?: string[];
  scopes: OAuthScope[];
  skipConsent?: boolean;
  uri?: string;
  icon?: string;
}
export interface CreateOAuthClientBody extends OAuthClientWritable {
  clientId: string;
  type: OAuthClient["type"];
  service: string;
}
export type UpdateOAuthClientBody = Partial<OAuthClientWritable> & { disabled?: boolean };
/** `CreatedOAuthClientSchema`: the secret, shown once, only for a confidential client. */
export type CreatedOAuthClient = { client: OAuthClient; clientSecret: string | null };
/** Group members are organization members; only the identity fields are needed here. */
export type GroupMember = Pick<Member, "userId" | "email" | "name">;
export type OAuthContinuation = { redirectTo: string };
