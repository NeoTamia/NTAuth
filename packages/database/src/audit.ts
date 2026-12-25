import { IAM_AUDIT_ACTIONS } from "./audit-actions/iam";
import { IDENTITY_AUDIT_ACTIONS } from "./audit-actions/identity";
import { OAUTH_AUDIT_ACTIONS } from "./audit-actions/oauth";
import { ORGANIZATION_AUDIT_ACTIONS } from "./audit-actions/organizations";
import { SYSTEM_AUDIT_ACTIONS } from "./audit-actions/system";
import type { Executor } from "./client";
import { auditEvents } from "./schema/audit";

/** Every recordable action and its metadata allowlist, merged from the per-lot files. */
export const AUDIT_ACTIONS = Object.freeze({
  ...SYSTEM_AUDIT_ACTIONS,
  ...IDENTITY_AUDIT_ACTIONS,
  ...ORGANIZATION_AUDIT_ACTIONS,
  ...IAM_AUDIT_ACTIONS,
  ...OAUTH_AUDIT_ACTIONS,
});

export type AuditAction = keyof typeof AUDIT_ACTIONS;
export type AuditMetadataKey<A extends AuditAction> = (typeof AUDIT_ACTIONS)[A][number];
export type AuditScalar = string | number | boolean | null;
export type AuditOutcome = "success" | "denied" | "failure";

export type AuditActor =
  { type: "user"; userId: string } | { type: "system" } | { type: "client"; clientId: string; userId?: string | null };

export interface AuditEventInput<A extends AuditAction = AuditAction> {
  action: A;
  outcome: AuditOutcome;
  actor: AuditActor;
  /** Server-generated request ID (SEC-06); system jobs pass their own random UUID. */
  requestId: string;
  resourceType: string;
  resourceId?: string | null;
  organizationId?: string | null;
  service?: string | null;
  metadata?: Partial<Record<AuditMetadataKey<A>, AuditScalar | undefined>>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SERVICE_KEY = /^[a-z][a-z0-9-]{0,62}$/;
const RESOURCE_TYPE = /^[a-z][a-z0-9_.-]{0,63}$/;
// The metadata column check allows 4 096 bytes; stay well below whatever the values contain.
const MAX_METADATA_JSON = 3_000;

/**
 * Bounded and storable: PostgreSQL refuses `\u0000` in text and jsonb, and a lone surrogate (also
 * left by the cut) in jsonb, so a client-supplied value would otherwise make the audit insert fail
 * (V2-14).
 */
function boundString(value: string, length: number): string {
  const storable = value.replaceAll("\u0000", "");
  return (storable.length > length ? storable.slice(0, length) : storable).toWellFormed();
}

/**
 * Keeps only allowlisted keys with scalar values, bounded so the row always fits the check
 * constraint: an audit write never fails because of data a client supplied (SEC-06, SEC-27).
 */
export function sanitizeAuditMetadata(
  action: AuditAction,
  metadata: Record<string, unknown> = {}
): Record<string, AuditScalar> {
  const allowed = new Set<string>(AUDIT_ACTIONS[action]);
  const build = (maxString: number) => {
    const safe: Record<string, AuditScalar> = {};
    for (const [key, value] of Object.entries(metadata)) {
      if (!allowed.has(key) || value === undefined) continue;
      if (typeof value === "string") safe[key] = boundString(value, maxString);
      else if (typeof value === "number") safe[key] = Number.isFinite(value) ? value : null;
      else if (typeof value === "boolean" || value === null) safe[key] = value;
    }
    return safe;
  };
  for (const maxString of [256, 64, 16]) {
    const safe = build(maxString);
    if (JSON.stringify(safe).length <= MAX_METADATA_JSON) return safe;
  }
  return {};
}

/**
 * Appends one audit event with the caller's executor: pass the mutation's transaction so the
 * event commits or rolls back with it. Programming errors (unknown action, non-UUID request ID)
 * throw; client-controlled fields are normalised instead.
 */
export async function recordAudit<A extends AuditAction>(
  executor: Executor,
  event: AuditEventInput<A>
): Promise<string> {
  if (!Object.hasOwn(AUDIT_ACTIONS, event.action)) throw new Error(`Unknown audit action: ${event.action}`);
  if (!UUID.test(event.requestId)) throw new Error("Audit request IDs must be server-generated UUIDs");
  if (!RESOURCE_TYPE.test(event.resourceType)) throw new Error(`Invalid audit resource type: ${event.resourceType}`);
  const actorUserId = event.actor.type === "system" ? null : (event.actor.userId ?? null);
  const [row] = await executor
    .insert(auditEvents)
    .values({
      action: event.action,
      outcome: event.outcome,
      actorType: event.actor.type,
      actorUserId: actorUserId === null ? null : boundString(actorUserId, 64),
      clientId: event.actor.type === "client" ? boundString(event.actor.clientId, 128) : null,
      requestId: event.requestId,
      resourceType: event.resourceType,
      resourceId:
        event.resourceId === undefined || event.resourceId === null ? null : boundString(event.resourceId, 256),
      organizationId: event.organizationId && UUID.test(event.organizationId) ? event.organizationId : null,
      service: event.service && SERVICE_KEY.test(event.service) ? event.service : null,
      metadata: sanitizeAuditMetadata(event.action, event.metadata as Record<string, unknown> | undefined),
    })
    .returning({ id: auditEvents.id });
  if (!row) throw new Error("Audit insert returned no row");
  return row.id;
}
