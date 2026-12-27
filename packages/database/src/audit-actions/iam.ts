// Owned by lot L3. Add an action here before recording it; keys outside the list are dropped.
// `idempotent` marks a repeated revocation, detachment or group membership change (same outcome,
// nothing changed). Denied attempts use the same action with outcome `denied` and `errorCode`.
import type { AuditActionMap } from "./types";

export const IAM_AUDIT_ACTIONS = {
  "service.created": ["ownerUserId", "errorCode"],
  "service.updated": ["fields", "ownerUserId", "status", "errorCode"],
  "catalog.entry.created": ["kind", "identifier", "errorCode"],
  "catalog.entry.updated": ["identifier", "status", "errorCode"],
  "service_grant.created": ["targetUserId", "grantId", "errorCode"],
  "service_grant.updated": ["targetUserId", "grantId", "from", "to", "errorCode"],
  "service_grant.revoked": ["targetUserId", "grantId", "idempotent", "errorCode"],
  "iam.group.created": ["groupId", "errorCode"],
  "iam.group.updated": ["groupId", "errorCode"],
  "iam.group.deleted": ["groupId", "detachedPolicies", "removedMembers", "errorCode"],
  "iam.group.member_added": ["groupId", "targetUserId", "idempotent", "errorCode"],
  "iam.group.member_removed": ["groupId", "targetUserId", "idempotent", "errorCode"],
  "iam.policy.created": ["policyId", "version", "documentHash", "errorCode"],
  "iam.policy.updated": ["policyId", "fields", "status", "errorCode"],
  "iam.policy.version_created": ["policyId", "version", "documentHash", "errorCode"],
  "iam.policy.rolled_back": ["policyId", "version", "targetVersion", "errorCode"],
  "iam.policy.attached": ["policyId", "attachmentId", "principalType", "targetUserId", "groupId", "role", "errorCode"],
  "iam.policy.detached": ["policyId", "attachmentId", "principalType", "idempotent", "errorCode"],
} as const satisfies AuditActionMap;
