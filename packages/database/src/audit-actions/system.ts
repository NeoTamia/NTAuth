// Owned by the socle (worker jobs and operator procedures).
import type { AuditActionMap } from "./types";

export const SYSTEM_AUDIT_ACTIONS = {
  "system.audit.purged": ["count", "retentionDays"],
  "system.jobs.purged": ["count", "retentionDays"],
  "system.keyring.reencrypted": ["count", "fromVersion", "toVersion", "table"],
  // `bun run auth:secret-rotated` (NTAUTH-128): `mode` is scheduled or emergency.
  "auth.secret.rotated": ["mode", "activeVersion", "revokedSessions", "revokedRefreshTokens"],
  // A 403 FORBIDDEN of an authenticated user that no domain audited with its own action (guards).
  "authorization.denied": ["errorCode", "method", "route"],
} as const satisfies AuditActionMap;
