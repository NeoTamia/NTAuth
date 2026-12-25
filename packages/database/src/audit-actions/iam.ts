// Owned by lot L3. Add an action here before recording it; keys outside the list are dropped.
import type { AuditActionMap } from "./types";

export const IAM_AUDIT_ACTIONS = {
  "service.created": ["ownerUserId"],
  "service.updated": ["fields", "ownerUserId", "status"],
  "catalog.entry.created": ["kind", "identifier"],
  "catalog.entry.updated": ["identifier", "status"],
  "service_grant.created": ["targetUserId", "grantId"],
  "service_grant.updated": ["targetUserId", "grantId", "from", "to"],
  "service_grant.revoked": ["targetUserId", "grantId"],
  "iam.group.created": ["groupId"],
  "iam.group.updated": ["groupId"],
  "iam.group.deleted": ["groupId"],
  "iam.group.member_added": ["groupId", "targetUserId"],
  "iam.group.member_removed": ["groupId", "targetUserId"],
  "iam.policy.created": ["policyId", "version", "documentHash"],
  "iam.policy.updated": ["policyId", "fields", "status"],
  "iam.policy.version_created": ["policyId", "version", "documentHash"],
  "iam.policy.rolled_back": ["policyId", "version", "targetVersion"],
  "iam.policy.attached": ["policyId", "attachmentId", "principalType"],
  "iam.policy.detached": ["policyId", "attachmentId", "principalType"],
} as const satisfies AuditActionMap;
