// Owned by lot L2 after the socle (spec 3.1).
import { Type, type Static, type StaticDecode } from "typebox";
import {
  CursorQuerySchema,
  DateTimeSchema,
  DisplayNameSchema,
  EmailSchema,
  ExtendObject,
  OpaqueTokenSchema,
  PageOf,
  PasswordSchema,
  SlugSchema,
  UserIdSchema,
  UuidSchema,
} from "./common";
import { MembershipStatusSchema, OrganizationRoleSchema, OrganizationStatusSchema, UserStatusSchema } from "./enums";

export const OrganizationSchema = Type.Object(
  {
    id: UuidSchema,
    name: DisplayNameSchema,
    slug: SlugSchema,
    status: OrganizationStatusSchema,
    memberCount: Type.Integer({ minimum: 0 }),
    createdAt: DateTimeSchema,
    updatedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const CreateOrganizationSchema = Type.Object(
  { name: DisplayNameSchema, slug: SlugSchema },
  { additionalProperties: false }
);
export const UpdateOrganizationSchema = Type.Object(
  { name: Type.Optional(DisplayNameSchema), status: Type.Optional(OrganizationStatusSchema) },
  { additionalProperties: false, minProperties: 1 }
);
export const OrganizationParamsSchema = Type.Object({ orgId: UuidSchema }, { additionalProperties: false });
export const MemberParamsSchema = Type.Object(
  { orgId: UuidSchema, userId: UserIdSchema },
  { additionalProperties: false }
);
export const OrganizationListQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({
    query: Type.Optional(Type.String({ maxLength: 160 })),
    status: Type.Optional(OrganizationStatusSchema),
  })
);

export const MemberSchema = Type.Object(
  {
    /** Additive (L2): lets a user's detail name the organization of each membership. */
    organizationId: Type.Optional(UuidSchema),
    organizationName: Type.Optional(Type.String({ maxLength: 160 })),
    userId: UserIdSchema,
    email: EmailSchema,
    name: Type.String({ maxLength: 160 }),
    role: OrganizationRoleSchema,
    status: MembershipStatusSchema,
    userStatus: UserStatusSchema,
    joinedAt: DateTimeSchema,
    updatedAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const MemberQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({
    role: Type.Optional(OrganizationRoleSchema),
    status: Type.Optional(MembershipStatusSchema),
    query: Type.Optional(Type.String({ maxLength: 160 })),
  })
);
export const UpdateMemberSchema = Type.Object(
  {
    role: Type.Optional(OrganizationRoleSchema),
    status: Type.Optional(Type.Union([Type.Literal("active"), Type.Literal("suspended")])),
  },
  { additionalProperties: false, minProperties: 1 }
);

export const InvitationStatusSchema = Type.Union([
  Type.Literal("pending"),
  Type.Literal("accepted"),
  Type.Literal("cancelled"),
]);
export const InvitationSchema = Type.Object(
  {
    id: UuidSchema,
    organizationId: UuidSchema,
    email: EmailSchema,
    role: OrganizationRoleSchema,
    status: InvitationStatusSchema,
    expired: Type.Boolean(),
    invitedBy: Type.Object(
      { userId: UserIdSchema, name: Type.String({ maxLength: 160 }) },
      { additionalProperties: false }
    ),
    expiresAt: DateTimeSchema,
    createdAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const InvitationParamsSchema = Type.Object({ invitationId: UuidSchema }, { additionalProperties: false });
export const InvitationQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({ status: Type.Optional(InvitationStatusSchema) })
);
export const CreateInvitationSchema = Type.Object(
  { email: EmailSchema, role: OrganizationRoleSchema },
  { additionalProperties: false }
);
export const InvitationTokenSchema = Type.Object({ token: OpaqueTokenSchema }, { additionalProperties: false });
export const InvitationPreviewSchema = Type.Object(
  {
    organizationName: Type.String({ maxLength: 160 }),
    role: OrganizationRoleSchema,
    maskedEmail: Type.String({ maxLength: 320 }),
    accountExists: Type.Boolean(),
    expiresAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
/** `name` and `password` are required when the account does not exist, forbidden otherwise. */
export const AcceptInvitationSchema = Type.Object(
  { token: OpaqueTokenSchema, name: Type.Optional(DisplayNameSchema), password: Type.Optional(PasswordSchema) },
  { additionalProperties: false }
);
export const AcceptedInvitationSchema = Type.Object(
  { organizationId: UuidSchema, next: Type.Literal("/sign-in") },
  { additionalProperties: false }
);

export const OrganizationPageSchema = PageOf(OrganizationSchema);
export const MemberPageSchema = PageOf(MemberSchema);
export const InvitationPageSchema = PageOf(InvitationSchema);

export type Organization = StaticDecode<typeof OrganizationSchema>;
export type Member = StaticDecode<typeof MemberSchema>;
export type Invitation = StaticDecode<typeof InvitationSchema>;
export type InvitationPreview = StaticDecode<typeof InvitationPreviewSchema>;
export type CreateOrganization = Static<typeof CreateOrganizationSchema>;
export type CreateInvitation = Static<typeof CreateInvitationSchema>;
