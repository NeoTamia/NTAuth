// Owned by lot L2. Add an action here before recording it; keys outside the list are dropped.
import type { AuditActionMap } from "./types";

export const ORGANIZATION_AUDIT_ACTIONS = {
  "organization.created": ["slug"],
  "organization.updated": ["fields"],
  "organization.status_changed": ["from", "to"],
  "member.role_changed": ["targetUserId", "from", "to"],
  "member.status_changed": ["targetUserId", "from", "to"],
  "member.removed": ["targetUserId", "revokedGrants", "detachedPolicies", "removedFromGroups"],
  "invitation.created": ["role", "invitationId", "replacedInvitationId"],
  "invitation.cancelled": ["invitationId"],
  "invitation.accepted": ["invitationId", "role", "accountCreated"],
  "user.status_changed": ["targetUserId", "from", "to", "revokedSessions"],
  "user.deleted": ["targetUserId"],
  "user.sessions_revoked": ["targetUserId", "count"],
  "platform_role.granted": ["targetUserId", "role"],
  "platform_role.revoked": ["targetUserId", "role"],
  "audit.exported": ["rows", "truncated"],
} as const satisfies AuditActionMap;
