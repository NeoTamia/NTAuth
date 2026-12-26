// Owned by lot L3 after the socle (spec 3.1).
import { POLICY_DOCUMENT_VERSION, POLICY_LIMITS } from "@neotamia/permissions";
import { Type, type Static, type StaticDecode } from "typebox";
import {
  CursorQuerySchema,
  DateTimeSchema,
  PageOf,
  DisplayNameSchema,
  EmailSchema,
  ExtendObject,
  ServiceKeySchema,
  SlugSchema,
  UserIdSchema,
  UuidSchema,
} from "./common";
import { OrganizationRoleSchema } from "./enums";

const UserRef = Type.Object(
  { userId: UserIdSchema, name: Type.String({ maxLength: 160 }) },
  { additionalProperties: false }
);
const Sha256Hex = Type.String({ pattern: "^[0-9a-f]{64}$" });

export const ServiceStatusSchema = Type.Union([Type.Literal("active"), Type.Literal("inactive")]);
export const ServiceSchema = Type.Object(
  {
    key: ServiceKeySchema,
    name: DisplayNameSchema,
    status: ServiceStatusSchema,
    owner: UserRef,
    createdAt: DateTimeSchema,
    updatedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const CreateServiceSchema = Type.Object(
  { key: ServiceKeySchema, name: DisplayNameSchema, ownerUserId: UserIdSchema },
  { additionalProperties: false }
);
export const UpdateServiceSchema = Type.Object(
  {
    name: Type.Optional(DisplayNameSchema),
    status: Type.Optional(ServiceStatusSchema),
    ownerUserId: Type.Optional(UserIdSchema),
  },
  { additionalProperties: false, minProperties: 1 }
);
export const ServiceParamsSchema = Type.Object({ serviceKey: ServiceKeySchema }, { additionalProperties: false });

export const CatalogKindSchema = Type.Union([Type.Literal("action"), Type.Literal("resource")]);
export const CatalogEntrySchema = Type.Object(
  {
    id: UuidSchema,
    service: ServiceKeySchema,
    kind: CatalogKindSchema,
    identifier: Type.String({ maxLength: 256 }),
    description: Type.Union([Type.String({ maxLength: 500 }), Type.Null()]),
    status: ServiceStatusSchema,
    createdAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const CreateCatalogEntrySchema = Type.Object(
  {
    kind: CatalogKindSchema,
    identifier: Type.String({ minLength: 3, maxLength: 256 }),
    description: Type.Optional(Type.String({ maxLength: 500 })),
  },
  { additionalProperties: false }
);
export const UpdateCatalogEntrySchema = Type.Object(
  { description: Type.Optional(Type.String({ maxLength: 500 })), status: Type.Optional(ServiceStatusSchema) },
  { additionalProperties: false, minProperties: 1 }
);
export const CatalogEntryParamsSchema = Type.Object({ entryId: UuidSchema }, { additionalProperties: false });
export const CatalogQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({ kind: Type.Optional(CatalogKindSchema), status: Type.Optional(ServiceStatusSchema) })
);

const ConditionValue = Type.Union([
  Type.Boolean(),
  Type.String({ minLength: 1, maxLength: 256 }),
  Type.Array(Type.String({ minLength: 1, maxLength: 256 }), {
    minItems: 1,
    maxItems: POLICY_LIMITS.conditionValuesPerKey,
  }),
]);
const ConditionBlock = Type.Record(Type.String({ maxLength: 64 }), ConditionValue, {
  minProperties: 1,
  maxProperties: POLICY_LIMITS.conditionKeysPerStatement,
});
export const PolicyStatementSchema = Type.Object(
  {
    sid: Type.Optional(Type.String({ minLength: 1, maxLength: POLICY_LIMITS.sidLength, pattern: "^[A-Za-z0-9_-]+$" })),
    effect: Type.Union([Type.Literal("Allow"), Type.Literal("Deny")]),
    actions: Type.Array(Type.String({ maxLength: 256 }), {
      minItems: 1,
      maxItems: POLICY_LIMITS.actionsPerStatement,
    }),
    resources: Type.Array(Type.String({ maxLength: 256 }), {
      minItems: 1,
      maxItems: POLICY_LIMITS.resourcesPerStatement,
    }),
    conditions: Type.Optional(
      Type.Object(
        {
          StringEquals: Type.Optional(ConditionBlock),
          StringNotEquals: Type.Optional(ConditionBlock),
          StringLike: Type.Optional(ConditionBlock),
          Bool: Type.Optional(ConditionBlock),
        },
        { additionalProperties: false, minProperties: 1 }
      )
    ),
  },
  { additionalProperties: false }
);
/**
 * Structural validation only. Semantic validation (identifiers, catalogue, variable types) stays
 * in `parsePolicyDocument` of @neotamia/permissions; a parity test keeps both in agreement on the
 * shared fixture corpus.
 */
export const PolicyDocumentSchema = Type.Object(
  {
    version: Type.Literal(POLICY_DOCUMENT_VERSION),
    statements: Type.Array(PolicyStatementSchema, { minItems: 1, maxItems: POLICY_LIMITS.statements }),
  },
  { additionalProperties: false }
);

export const PolicyStatusSchema = Type.Union([Type.Literal("active"), Type.Literal("inactive")]);
export const PolicySchema = Type.Object(
  {
    id: UuidSchema,
    organizationId: UuidSchema,
    service: ServiceKeySchema,
    name: DisplayNameSchema,
    status: PolicyStatusSchema,
    currentVersion: Type.Integer({ minimum: 1 }),
    document: PolicyDocumentSchema,
    documentHash: Sha256Hex,
    attachmentCount: Type.Integer({ minimum: 0 }),
    createdAt: DateTimeSchema,
    updatedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const PolicyVersionSchema = Type.Object(
  {
    version: Type.Integer({ minimum: 1 }),
    document: PolicyDocumentSchema,
    documentHash: Sha256Hex,
    sourceVersion: Type.Union([Type.Integer({ minimum: 1 }), Type.Null()]),
    createdBy: UserRef,
    createdAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const CreatePolicySchema = Type.Object(
  { service: ServiceKeySchema, name: DisplayNameSchema, document: PolicyDocumentSchema },
  { additionalProperties: false }
);
export const CreatePolicyVersionSchema = Type.Object(
  { document: PolicyDocumentSchema, expectedVersion: Type.Integer({ minimum: 1 }) },
  { additionalProperties: false }
);
export const RollbackPolicySchema = Type.Object(
  { targetVersion: Type.Integer({ minimum: 1 }), expectedVersion: Type.Integer({ minimum: 1 }) },
  { additionalProperties: false }
);
export const UpdatePolicySchema = Type.Object(
  { name: Type.Optional(DisplayNameSchema), status: Type.Optional(PolicyStatusSchema) },
  { additionalProperties: false, minProperties: 1 }
);
export const ValidatePolicySchema = Type.Object(
  { service: ServiceKeySchema, document: Type.Unknown() },
  { additionalProperties: false }
);
export const PolicyValidationResultSchema = Type.Object(
  {
    valid: Type.Boolean(),
    issues: Type.Array(
      Type.Object(
        { path: Type.String({ maxLength: 512 }), code: Type.String({ maxLength: 64 }), message: Type.String() },
        { additionalProperties: false }
      ),
      { maxItems: 200 }
    ),
  },
  { additionalProperties: false }
);
export const PolicyParamsSchema = Type.Object({ policyId: UuidSchema }, { additionalProperties: false });
export const PolicyVersionParamsSchema = Type.Object(
  { policyId: UuidSchema, version: Type.Integer({ minimum: 1 }) },
  { additionalProperties: false }
);
export const PolicyListQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({ service: Type.Optional(ServiceKeySchema), status: Type.Optional(PolicyStatusSchema) })
);

export const PrincipalSchema = Type.Union([
  Type.Object({ type: Type.Literal("user"), userId: UserIdSchema }, { additionalProperties: false }),
  Type.Object({ type: Type.Literal("group"), groupId: UuidSchema }, { additionalProperties: false }),
  Type.Object({ type: Type.Literal("role"), role: OrganizationRoleSchema }, { additionalProperties: false }),
]);
export const AttachmentSchema = Type.Object(
  {
    id: UuidSchema,
    policyId: UuidSchema,
    principal: PrincipalSchema,
    principalLabel: Type.String({ maxLength: 320 }),
    createdBy: UserIdSchema,
    createdAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const CreateAttachmentSchema = Type.Object({ principal: PrincipalSchema }, { additionalProperties: false });
export const AttachmentParamsSchema = Type.Object({ attachmentId: UuidSchema }, { additionalProperties: false });

export const GroupSchema = Type.Object(
  {
    id: UuidSchema,
    organizationId: UuidSchema,
    name: DisplayNameSchema,
    memberCount: Type.Integer({ minimum: 0 }),
    createdAt: DateTimeSchema,
    updatedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const CreateGroupSchema = Type.Object({ name: DisplayNameSchema }, { additionalProperties: false });
export const UpdateGroupSchema = CreateGroupSchema;
export const GroupParamsSchema = Type.Object({ groupId: UuidSchema }, { additionalProperties: false });
export const GroupMemberParamsSchema = Type.Object(
  { groupId: UuidSchema, userId: UserIdSchema },
  { additionalProperties: false }
);

export const ServiceGrantStatusSchema = Type.Union([
  Type.Literal("active"),
  Type.Literal("inactive"),
  Type.Literal("revoked"),
]);
export const ServiceGrantSchema = Type.Object(
  {
    id: UuidSchema,
    organizationId: UuidSchema,
    service: ServiceKeySchema,
    user: Type.Object(
      { userId: UserIdSchema, name: Type.String({ maxLength: 160 }), email: EmailSchema },
      { additionalProperties: false }
    ),
    status: ServiceGrantStatusSchema,
    createdBy: UserIdSchema,
    createdAt: DateTimeSchema,
    revokedAt: Type.Union([DateTimeSchema, Type.Null()]),
  },
  { additionalProperties: false }
);
export const CreateServiceGrantSchema = Type.Object(
  { service: ServiceKeySchema, userId: UserIdSchema },
  { additionalProperties: false }
);
export const UpdateServiceGrantSchema = Type.Object(
  { status: Type.Union([Type.Literal("active"), Type.Literal("inactive")]) },
  { additionalProperties: false }
);
export const ServiceGrantParamsSchema = Type.Object({ grantId: UuidSchema }, { additionalProperties: false });
export const ServiceGrantQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({
    service: Type.Optional(ServiceKeySchema),
    status: Type.Optional(ServiceGrantStatusSchema),
    userId: Type.Optional(UserIdSchema),
  })
);

export const EffectivePoliciesQuerySchema = Type.Object(
  { organization_id: UuidSchema, service: ServiceKeySchema },
  { additionalProperties: false }
);
export const MemberEffectivePoliciesQuerySchema = Type.Object(
  { service: ServiceKeySchema },
  { additionalProperties: false }
);
export const EffectivePoliciesSchema = Type.Object(
  {
    etag: Type.String({ pattern: '^"[0-9a-f]{64}"$' }),
    organizationId: UuidSchema,
    service: ServiceKeySchema,
    subjectUserId: UserIdSchema,
    policies: Type.Array(
      Type.Object(
        {
          id: UuidSchema,
          name: Type.String({ maxLength: 160 }),
          version: Type.Integer({ minimum: 1 }),
          documentHash: Sha256Hex,
          statements: Type.Array(PolicyStatementSchema),
        },
        { additionalProperties: false }
      )
    ),
    statements: Type.Array(PolicyStatementSchema),
    /** V1 condition variables, for a faithful local evaluation. */
    conditionContext: Type.Object(
      {
        user: Type.Object(
          { id: UserIdSchema, name: Type.String(), email: EmailSchema, email_verified: Type.Boolean() },
          { additionalProperties: false }
        ),
        organization: Type.Object(
          { id: UuidSchema, slug: SlugSchema, role: OrganizationRoleSchema },
          { additionalProperties: false }
        ),
        service: Type.Object({ key: ServiceKeySchema }, { additionalProperties: false }),
      },
      { additionalProperties: false }
    ),
  },
  { additionalProperties: false }
);

// Additions of lot L3 (additive, announced to L6): pages, group members, the admin view of a
// member's effective policies and its route parameters.
export const ServicePageSchema = PageOf(ServiceSchema);
export const CatalogPageSchema = PageOf(CatalogEntrySchema);
export const ServiceGrantPageSchema = PageOf(ServiceGrantSchema);
export const GroupPageSchema = PageOf(GroupSchema);
export const GroupMemberSchema = Type.Object(
  {
    userId: UserIdSchema,
    name: Type.String({ maxLength: 160 }),
    email: EmailSchema,
    addedBy: UserIdSchema,
    addedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const GroupMemberPageSchema = PageOf(GroupMemberSchema);
export const PolicyPageSchema = PageOf(PolicySchema);
export const PolicyVersionPageSchema = PageOf(PolicyVersionSchema);
export const AttachmentPageSchema = PageOf(AttachmentSchema);
export const MemberEffectivePoliciesParamsSchema = Type.Object(
  { orgId: UuidSchema, userId: UserIdSchema },
  { additionalProperties: false }
);
/** Path that attaches a policy to the member: directly, through their role or through a group. */
export const EffectivePolicySourceSchema = Type.Union([
  Type.Object({ type: Type.Literal("user") }, { additionalProperties: false }),
  Type.Object({ type: Type.Literal("role"), role: OrganizationRoleSchema }, { additionalProperties: false }),
  Type.Object(
    { type: Type.Literal("group"), groupId: UuidSchema, groupName: Type.String({ maxLength: 160 }) },
    { additionalProperties: false }
  ),
]);
/**
 * Read-only admin view (spec 5.4). `access` says why the lists may be empty: `granted` (active
 * member, active grant), `no_grant` (active member without an active grant for the service) or
 * `inactive` (membership, user, organization or service not active).
 */
export const MemberEffectivePoliciesSchema = Type.Object(
  {
    organizationId: UuidSchema,
    service: ServiceKeySchema,
    subjectUserId: UserIdSchema,
    access: Type.Union([Type.Literal("granted"), Type.Literal("no_grant"), Type.Literal("inactive")]),
    grantStatus: Type.Union([ServiceGrantStatusSchema, Type.Null()]),
    policies: Type.Array(
      Type.Object(
        {
          id: UuidSchema,
          name: Type.String({ maxLength: 160 }),
          version: Type.Integer({ minimum: 1 }),
          documentHash: Sha256Hex,
          statements: Type.Array(PolicyStatementSchema),
          sources: Type.Array(EffectivePolicySourceSchema, { minItems: 1 }),
        },
        { additionalProperties: false }
      )
    ),
    statements: Type.Array(PolicyStatementSchema),
  },
  { additionalProperties: false }
);

export type Service = StaticDecode<typeof ServiceSchema>;
export type CatalogEntry = StaticDecode<typeof CatalogEntrySchema>;
export type PolicyDocumentContract = Static<typeof PolicyDocumentSchema>;
export type Policy = StaticDecode<typeof PolicySchema>;
export type PolicyVersion = StaticDecode<typeof PolicyVersionSchema>;
export type Principal = Static<typeof PrincipalSchema>;
export type Attachment = StaticDecode<typeof AttachmentSchema>;
export type Group = StaticDecode<typeof GroupSchema>;
export type ServiceGrant = StaticDecode<typeof ServiceGrantSchema>;
export type EffectivePolicies = Static<typeof EffectivePoliciesSchema>;
export type GroupMember = StaticDecode<typeof GroupMemberSchema>;
export type MemberEffectivePolicies = Static<typeof MemberEffectivePoliciesSchema>;
