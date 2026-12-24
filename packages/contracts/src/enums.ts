// Frozen after the socle, like common.ts. Shared enumerations live here so the lot files can
// import each other's types without circular module imports (identity, organizations and users
// all need them). Lots extend them only through the integrator.
import { Type, type Static } from "typebox";

export const PlatformRoleSchema = Type.Literal("platform_admin");
export const MfaStateSchema = Type.Union([
  Type.Literal("not_enrolled"),
  Type.Literal("pending"),
  Type.Literal("verified"),
]);
export const OrganizationRoleSchema = Type.Union([
  Type.Literal("owner"),
  Type.Literal("admin"),
  Type.Literal("member"),
]);
export const OrganizationStatusSchema = Type.Union([Type.Literal("active"), Type.Literal("suspended")]);
export const MembershipStatusSchema = Type.Union([
  Type.Literal("active"),
  Type.Literal("suspended"),
  Type.Literal("removed"),
]);
export const UserStatusSchema = Type.Union([
  Type.Literal("active"),
  Type.Literal("suspended"),
  Type.Literal("deactivated"),
  Type.Literal("deleted"),
]);

export type PlatformRole = Static<typeof PlatformRoleSchema>;
export type MfaState = Static<typeof MfaStateSchema>;
export type OrganizationRole = Static<typeof OrganizationRoleSchema>;
export type OrganizationStatus = Static<typeof OrganizationStatusSchema>;
export type MembershipStatus = Static<typeof MembershipStatusSchema>;
export type UserStatus = Static<typeof UserStatusSchema>;
