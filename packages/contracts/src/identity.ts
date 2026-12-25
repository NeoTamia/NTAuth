// Owned by lot L1 after the socle (spec 3.1): additive changes are free and announced to L6.
import { Type, type Static, type StaticDecode } from "typebox";
import {
  DateTimeSchema,
  DisplayNameSchema,
  EmailSchema,
  PasswordSchema,
  ServiceKeySchema,
  SlugSchema,
  TotpCodeSchema,
  UserIdSchema,
  UuidSchema,
  OpaqueTokenSchema,
} from "./common";
import { MembershipStatusSchema, MfaStateSchema, OrganizationRoleSchema, PlatformRoleSchema } from "./enums";

const NullableDateTime = Type.Union([DateTimeSchema, Type.Null()]);
/**
 * When the current TOTP enrollment was verified (`mfa_enrollments.verified_at`, NTAUTH-132): a device
 * replacement moves it to the replacement date. `null` without a verified enrollment.
 */
const MfaEnrolledAt = NullableDateTime;

export const MeMembershipSchema = Type.Object(
  {
    organizationId: UuidSchema,
    organizationName: Type.String({ maxLength: 160 }),
    organizationSlug: SlugSchema,
    role: OrganizationRoleSchema,
    status: MembershipStatusSchema,
  },
  { additionalProperties: false }
);

export const MeSchema = Type.Object(
  {
    id: UserIdSchema,
    email: EmailSchema,
    name: DisplayNameSchema,
    platformRoles: Type.Array(PlatformRoleSchema, { maxItems: 8 }),
    memberships: Type.Array(MeMembershipSchema, { maxItems: 500 }),
    mfa: Type.Object(
      {
        state: MfaStateSchema,
        enrolledAt: MfaEnrolledAt,
        elevatedUntil: NullableDateTime,
        lockedUntil: NullableDateTime,
      },
      { additionalProperties: false }
    ),
    serviceOwnerOf: Type.Array(ServiceKeySchema, { maxItems: 500 }),
  },
  { additionalProperties: false }
);
export const UpdateMeSchema = Type.Object({ name: DisplayNameSchema }, { additionalProperties: false });

export const PasswordForgotSchema = Type.Object({ email: EmailSchema }, { additionalProperties: false });
export const PasswordResetSchema = Type.Object(
  { token: OpaqueTokenSchema, password: PasswordSchema },
  { additionalProperties: false }
);
export const PasswordChangeSchema = Type.Object(
  { currentPassword: Type.String({ minLength: 1, maxLength: 128 }), newPassword: PasswordSchema },
  { additionalProperties: false }
);

export const MfaStatusSchema = Type.Object(
  {
    state: MfaStateSchema,
    required: Type.Boolean(),
    enrolledAt: MfaEnrolledAt,
    elevatedUntil: NullableDateTime,
    lockedUntil: NullableDateTime,
  },
  { additionalProperties: false }
);
export const MfaEnrollmentStartSchema = Type.Object(
  { password: Type.String({ minLength: 1, maxLength: 128 }) },
  { additionalProperties: false }
);
/** Shown once; the plain secret is never returned again. */
export const MfaEnrollmentStartedSchema = Type.Object(
  {
    otpauthUri: Type.String({ maxLength: 512 }),
    secret: Type.String({ pattern: "^[A-Z2-7]{32}$" }),
    expiresAt: DateTimeSchema,
  },
  { additionalProperties: false }
);
export const MfaCodeSchema = Type.Object({ code: TotpCodeSchema }, { additionalProperties: false });
export const MfaElevationSchema = Type.Object({ elevatedUntil: DateTimeSchema }, { additionalProperties: false });
/** `DELETE /users/:userId/mfa` (lot L1, additive). */
export const MfaResetParamsSchema = Type.Object({ userId: UserIdSchema }, { additionalProperties: false });

export type Me = StaticDecode<typeof MeSchema>;
export type UpdateMe = Static<typeof UpdateMeSchema>;
export type MfaStatus = StaticDecode<typeof MfaStatusSchema>;
export type MfaEnrollmentStarted = StaticDecode<typeof MfaEnrollmentStartedSchema>;
export type MfaElevation = StaticDecode<typeof MfaElevationSchema>;
