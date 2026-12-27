// Owned by lot L2 after the socle (spec 3.1).
import { Type, type StaticDecode } from "typebox";
import { CursorQuerySchema, DateTimeSchema, EmailSchema, ExtendObject, PageOf, UserIdSchema } from "./common";
import { MfaStateSchema, PlatformRoleSchema, UserStatusSchema } from "./enums";
import { MemberSchema } from "./organizations";

export const UserSummarySchema = Type.Object(
  {
    id: UserIdSchema,
    email: EmailSchema,
    name: Type.String({ maxLength: 160 }),
    status: UserStatusSchema,
    platformRoles: Type.Array(PlatformRoleSchema, { maxItems: 8 }),
    mfaState: MfaStateSchema,
    organizationCount: Type.Integer({ minimum: 0 }),
    createdAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const UserDetailSchema = ExtendObject(
  UserSummarySchema,
  Type.Object({
    memberships: Type.Array(MemberSchema, { maxItems: 500 }),
    activeSessionCount: Type.Integer({ minimum: 0 }),
    statusChangedAt: Type.Union([DateTimeSchema, Type.Null()]),
  })
);
export const UserListQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({
    query: Type.Optional(Type.String({ maxLength: 160 })),
    status: Type.Optional(UserStatusSchema),
    platformRole: Type.Optional(PlatformRoleSchema),
  })
);
export const UpdateUserStatusSchema = Type.Object(
  { status: Type.Union([Type.Literal("active"), Type.Literal("suspended"), Type.Literal("deactivated")]) },
  { additionalProperties: false }
);
export const UserParamsSchema = Type.Object({ userId: UserIdSchema }, { additionalProperties: false });
export const PlatformRoleParamsSchema = Type.Object(
  { userId: UserIdSchema, role: PlatformRoleSchema },
  { additionalProperties: false }
);

export const UserPageSchema = PageOf(UserSummarySchema);
/** Answer of `POST /users/:userId/sessions/revoke`. */
export const RevokedSessionsSchema = Type.Object(
  {
    revokedSessions: Type.Integer({ minimum: 0 }),
    revokedRefreshTokens: Type.Integer({ minimum: 0 }),
  },
  { additionalProperties: false }
);
/** `PUT .../platform-roles/:role` carries no data; the CSRF guard requires a JSON body, so `{}`. */
export const EmptyBodySchema = Type.Object({}, { additionalProperties: false });

export type UserSummary = StaticDecode<typeof UserSummarySchema>;
export type UserDetail = StaticDecode<typeof UserDetailSchema>;
