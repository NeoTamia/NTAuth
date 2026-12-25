// Contract view of the Eden client for the /api/v1 routes of lots L1 to L4.
//
// Every call still goes through the Eden client of packages/api-client (one client, one fetch, one
// error path). Until the lot routes are merged into the API, its `App` type has empty lot plugins,
// so this file states the shape Eden will infer from the route schemas, typed by the contracts.
// At integration, `useApi()` drops the cast to `ContractApi` and the real Eden types take over:
// any drift between these declarations and the routes then shows up as a type error in the pages.
import type {
  AuditEvent,
  AuthorizationContext,
  CatalogEntry,
  CreateInvitation,
  CreateOrganization,
  EffectivePolicies,
  Group,
  Invitation,
  InvitationPreview,
  Me,
  Member,
  MembershipStatus,
  MfaEnrollmentStarted,
  MfaStatus,
  OAuthClient,
  OAuthScope,
  Organization,
  OrganizationRole,
  OrganizationStatus,
  PlatformRole,
  Policy,
  PolicyDocumentContract,
  PolicyVersion,
  Principal,
  PublicOAuthClient,
  Service,
  ServiceGrant,
  SigningKey,
  UserDetail,
  UserStatus,
  UserSummary,
} from "@neotamia/ntauth-contracts";

/** What an Eden call resolves to: `data` on success, `error` (status and decoded body) otherwise. */
export interface ApiResult<T> {
  data: T | null;
  error: { status: number; value: unknown } | null;
  response?: Response;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

interface CallOptions<Query> {
  query?: Query;
  headers?: Record<string, string>;
}

type Get<Res, Query = Record<string, never>> = (options?: CallOptions<Query>) => Promise<ApiResult<Res>>;
type Send<Body, Res, Query = Record<string, never>> = (
  body: Body,
  options?: CallOptions<Query>
) => Promise<ApiResult<Res>>;
type Remove<Res = unknown> = (
  body?: undefined,
  options?: CallOptions<Record<string, never>>
) => Promise<ApiResult<Res>>;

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
/** The secret is present only for a confidential client, once (spec 5.5). */
export type CreatedOAuthClient = OAuthClient & { clientSecret?: string };
/** Group members are organization members; only the identity fields are needed here. */
export type GroupMember = Pick<Member, "userId" | "email" | "name">;
export type OAuthContinuation = { redirectTo: string };

export interface ContractV1 {
  me: { get: Get<Me>; patch: Send<{ name: string }, Me> };
  password: {
    forgot: { post: Send<{ email: string }, unknown> };
    reset: { post: Send<{ token: string; password: string }, unknown> };
    change: { post: Send<{ currentPassword: string; newPassword: string }, unknown> };
  };
  mfa: {
    status: { get: Get<MfaStatus> };
    enrollment: {
      post: Send<{ password: string }, MfaEnrollmentStarted>;
      verify: { post: Send<{ code: string }, unknown> };
    };
    challenge: { post: Send<{ code: string }, { elevatedUntil: Date }> };
  };
  organizations: ((params: { orgId: string }) => {
    get: Get<Organization>;
    patch: Send<{ name?: string; status?: OrganizationStatus }, Organization>;
    members: ((params: { userId: string }) => {
      patch: Send<{ role?: OrganizationRole; status?: "active" | "suspended" }, Member>;
      delete: Remove;
      "effective-policies": { get: Get<EffectivePolicies, { service: string }> };
    }) & { get: Get<Page<Member>, MemberQuery> };
    invitations: { get: Get<Page<Invitation>, InvitationQuery>; post: Send<CreateInvitation, Invitation> };
    "service-grants": {
      get: Get<Page<ServiceGrant>, ServiceGrantQuery>;
      post: Send<{ service: string; userId: string }, ServiceGrant>;
    };
    groups: { get: Get<Page<Group>, CursorQuery>; post: Send<{ name: string }, Group> };
    policies: {
      get: Get<Page<Policy>, PolicyListQuery>;
      post: Send<{ service: string; name: string; document: PolicyDocumentContract }, Policy>;
    };
  }) & {
    get: Get<Page<Organization>, OrganizationListQuery>;
    post: Send<CreateOrganization, Organization>;
  };
  invitations: ((params: { invitationId: string }) => { delete: Remove }) & {
    preview: { post: Send<{ token: string }, InvitationPreview> };
    accept: { post: Send<{ token: string; name?: string; password?: string }, AcceptedInvitation> };
  };
  users: ((params: { userId: string }) => {
    get: Get<UserDetail>;
    delete: Remove;
    status: { patch: Send<{ status: "active" | "suspended" | "deactivated" }, UserDetail> };
    sessions: { revoke: { post: Send<Record<string, never>, unknown> } };
    mfa: { delete: Remove };
    "platform-roles": (params: { role: PlatformRole }) => { put: Send<Record<string, never>, unknown>; delete: Remove };
  }) & { get: Get<Page<UserSummary>, UserListQuery> };
  "audit-events": {
    get: Get<Page<AuditEvent>, AuditListQuery>;
    export: { get: Get<string, Omit<AuditListQuery, "cursor" | "limit">> };
    scopes: { get: Get<AuditScopes> };
  };
  services: ((params: { serviceKey: string }) => {
    patch: Send<UpdateServiceBody, Service>;
    catalog: {
      get: Get<Page<CatalogEntry>, CatalogQuery>;
      post: Send<CreateCatalogEntryBody, CatalogEntry>;
    };
  }) & { get: Get<Page<Service>, CursorQuery>; post: Send<CreateServiceBody, Service> };
  "catalog-entries": (params: { entryId: string }) => {
    patch: Send<UpdateCatalogEntryBody, CatalogEntry>;
  };
  "service-grants": (params: { grantId: string }) => {
    patch: Send<{ status: "active" | "inactive" }, ServiceGrant>;
    delete: Remove;
  };
  groups: (params: { groupId: string }) => {
    patch: Send<{ name: string }, Group>;
    delete: Remove;
    members: ((params: { userId: string }) => { put: Send<Record<string, never>, unknown>; delete: Remove }) & {
      get: Get<Page<GroupMember>, CursorQuery>;
    };
  };
  policies: ((params: { policyId: string }) => {
    get: Get<Policy>;
    patch: Send<{ name?: string; status?: Policy["status"] }, Policy>;
    versions: ((params: { version: number }) => { get: Get<PolicyVersion> }) & {
      get: Get<Page<PolicyVersion>, CursorQuery>;
      post: Send<{ document: PolicyDocumentContract; expectedVersion: number }, Policy>;
    };
    rollback: { post: Send<{ targetVersion: number; expectedVersion: number }, Policy> };
    attachments: {
      get: Get<Page<Attachment>, CursorQuery>;
      post: Send<{ principal: Principal }, Attachment>;
    };
  }) & { validate: { post: Send<{ service: string; document: unknown }, PolicyValidationResult> } };
  attachments: (params: { attachmentId: string }) => { delete: Remove };
  oauth: {
    clients: (params: { clientId: string }) => { public: { get: Get<PublicOAuthClient> } };
    "authorization-context": { post: Send<{ oauthQuery: string }, AuthorizationContext> };
    "organization-selection": { post: Send<{ oauthQuery: string; organizationId: string }, OAuthContinuation> };
    "signing-keys": {
      get: Get<Page<SigningKey>>;
      rotate: { post: Send<{ reason: "emergency" | "scheduled" }, RotatedSigningKey> };
    };
  };
  "oauth-clients": ((params: { clientId: string }) => {
    get: Get<OAuthClient>;
    patch: Send<UpdateOAuthClientBody, OAuthClient>;
    secret: { rotate: { post: Send<Record<string, never>, OAuthClientSecret> } };
  }) & {
    get: Get<Page<OAuthClient>, CursorQuery>;
    post: Send<CreateOAuthClientBody, CreatedOAuthClient>;
  };
}

export interface ContractApi {
  api: { v1: ContractV1 };
}
