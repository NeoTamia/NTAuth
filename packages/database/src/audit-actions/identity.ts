// Owned by lot L1. Add an action here before recording it; keys outside the list are dropped.
import type { AuditActionMap } from "./types";

export const IDENTITY_AUDIT_ACTIONS = {
  "auth.sign_in": ["reason"],
  "auth.sign_out": [],
  "me.updated": ["fields"],
  "password.reset_requested": [],
  "password.reset": ["revokedSessions"],
  "password.changed": ["revokedSessions"],
  "session.revoked": ["sessionId"],
  "sessions.revoked": ["count", "scope"],
  "mfa.enrollment.started": ["replacing"],
  "mfa.enrollment.verified": ["replaced", "clearedElevations"],
  "mfa.challenge": ["reason", "failedAttempts"],
  "mfa.locked": ["lockedUntil", "failedAttempts"],
  "mfa.reset": ["targetUserId"],
  "platform_admin.bootstrapped": [],
  "rate_limit.locked": ["rule", "retryAfterSeconds"],
} as const satisfies AuditActionMap;
