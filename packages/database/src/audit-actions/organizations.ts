// Owned by lot L2. Add an action here before recording it; keys outside the list are dropped.
// `reason` carries the problem code of a `denied` event (SEC-27), never a submitted value.
import type { AuditActionMap } from "./types";

export const ORGANIZATION_AUDIT_ACTIONS = {
  "organization.created": ["slug"],
  /** Name change, or name and status in one request (then `from` and `to` are the statuses). */
  "organization.updated": ["fields", "from", "to", "reason"],
  "organization.status_changed": ["from", "to", "reason"],
  "member.role_changed": ["targetUserId", "from", "to", "reason"],
  "member.status_changed": ["targetUserId", "from", "to", "reason"],
  /** Role and status changed by one request. */
  "member.updated": ["targetUserId", "fromRole", "toRole", "fromStatus", "toStatus", "reason"],
  "member.removed": ["targetUserId", "revokedGrants", "detachedPolicies", "removedFromGroups", "reason"],
  "invitation.created": ["role", "invitationId", "replacedInvitationId", "reason"],
  "invitation.cancelled": ["invitationId", "role", "reason"],
  "invitation.accepted": ["invitationId", "role", "accountCreated"],
  "user.status_changed": ["targetUserId", "from", "to", "revokedSessions", "revokedRefreshTokens", "reason"],
  "user.deleted": ["targetUserId", "revokedSessions", "removedMemberships", "reason"],
  "user.sessions_revoked": ["targetUserId", "count", "revokedRefreshTokens"],
  "platform_role.granted": ["targetUserId", "role", "reason"],
  "platform_role.revoked": ["targetUserId", "role", "reason"],
  "audit.exported": ["rows", "truncated"],
} as const satisfies AuditActionMap;
