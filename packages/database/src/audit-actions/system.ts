// Owned by the socle (worker jobs and operator procedures).
import type { AuditActionMap } from "./types";

export const SYSTEM_AUDIT_ACTIONS = {
  "system.audit.purged": ["count", "retentionDays"],
  "system.jobs.purged": ["count", "retentionDays"],
  "system.keyring.reencrypted": ["count", "fromVersion", "toVersion", "table"],
  "auth.secret.rotated": ["revokedSessions", "activeVersion"],
  // A 403 FORBIDDEN of an authenticated user that no domain audited with its own action (guards).
  "authorization.denied": ["errorCode", "method", "route"],
} as const satisfies AuditActionMap;
