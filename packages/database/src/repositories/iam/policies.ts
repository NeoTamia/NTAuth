// Versioned policies (spec 1.3, v1 `docs/iam/policy-versioning.md`): every change appends an
// immutable version, a rollback copies an older document into a new version, and writers present
// the version they read (optimistic concurrency, POLICY_VERSION_CONFLICT).
import { validatePolicyDocument, type PolicyDocument, type PolicyValidationIssue } from "@neotamia/permissions";
import { and, asc, desc, eq, gt, lt, or, sql } from "drizzle-orm";
import { recordAudit } from "../../audit";
import type { Executor, Transaction } from "../../client";
import { DomainError } from "../../errors";
import { user } from "../../schema/auth";
import { iamPolicies, iamPolicyVersions } from "../../schema/iam";
import { activeCatalog } from "./services";
import {
  decodeCursor,
  hashPolicyDocument,
  mapUniqueViolation,
  toPage,
  uuidOrNil,
  type IamActor,
  type Page,
} from "./shared";

export type PolicyStatus = "active" | "inactive";

export interface PolicyView {
  id: string;
  organizationId: string;
  service: string;
  name: string;
  status: PolicyStatus;
  currentVersion: number;
  document: PolicyDocument;
  documentHash: string;
  attachmentCount: number;
  createdAt: Date;
  updatedAt: Date;
}

export interface PolicyVersionView {
  version: number;
  document: PolicyDocument;
  documentHash: string;
  sourceVersion: number | null;
  createdBy: { userId: string; name: string };
  createdAt: Date;
}

export interface PolicyValidationOutcome {
  valid: boolean;
  issues: PolicyValidationIssue[];
}

const attachmentCount = sql<number>`(select count(*)::int from iam_policy_attachments a where a.policy_id = ${iamPolicies.id} and a.detached_at is null)`;

const policyColumns = {
  id: iamPolicies.id,
  organizationId: iamPolicies.organizationId,
  service: iamPolicies.service,
  name: iamPolicies.name,
  status: iamPolicies.status,
  currentVersion: iamPolicies.currentVersion,
  document: iamPolicyVersions.document,
  documentHash: iamPolicyVersions.documentHash,
  attachmentCount,
  createdAt: iamPolicies.createdAt,
  updatedAt: iamPolicies.updatedAt,
};

const currentVersionJoin = and(
  eq(iamPolicyVersions.policyId, iamPolicies.id),
  eq(iamPolicyVersions.version, iamPolicies.currentVersion)
);

export async function listPolicies(
  db: Executor,
  organizationId: string,
  query: { service?: string; status?: PolicyStatus; cursor?: string; limit?: number }
): Promise<Page<PolicyView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 2);
  const rows = await db
    .select(policyColumns)
    .from(iamPolicies)
    .innerJoin(iamPolicyVersions, currentVersionJoin)
    .where(
      and(
        eq(iamPolicies.organizationId, organizationId),
        query.service ? eq(iamPolicies.service, query.service) : undefined,
        query.status ? eq(iamPolicies.status, query.status) : undefined,
        after
          ? or(
              gt(iamPolicies.name, String(after[0])),
              and(eq(iamPolicies.name, String(after[0])), gt(iamPolicies.id, uuidOrNil(after[1])))
            )
          : undefined
      )
    )
    .orderBy(asc(iamPolicies.name), asc(iamPolicies.id))
    .limit(limit + 1);
  return toPage(
    rows,
    limit,
    row => row,
    row => [row.name, row.id]
  );
}

export async function getPolicy(db: Executor, policyId: string): Promise<PolicyView | null> {
  const [row] = await db
    .select(policyColumns)
    .from(iamPolicies)
    .innerJoin(iamPolicyVersions, currentVersionJoin)
    .where(eq(iamPolicies.id, policyId))
    .limit(1);
  return row ?? null;
}

/** Organization and service of a policy, for the authorization check (SEC-29). */
export async function policyScope(
  db: Executor,
  policyId: string
): Promise<{ organizationId: string; service: string } | null> {
  const [row] = await db
    .select({ organizationId: iamPolicies.organizationId, service: iamPolicies.service })
    .from(iamPolicies)
    .where(eq(iamPolicies.id, policyId))
    .limit(1);
  return row ?? null;
}

/**
 * Semantic validation against the active catalogue of an active service (wildcards must be
 * declared as such, every identifier belongs to the service). Unknown or inactive service: 404.
 */
export async function validatePolicyForService(
  db: Executor,
  service: string,
  document: unknown
): Promise<PolicyValidationOutcome & { document?: PolicyDocument }> {
  const catalogue = await activeCatalog(db, service);
  if (!catalogue) throw new DomainError("NOT_FOUND", { detail: "Unknown or inactive service" });
  const result = validatePolicyDocument(document, { ...catalogue, expectedService: service });
  return result.ok ? { valid: true, issues: [], document: result.value } : { valid: false, issues: result.issues };
}

async function validDocument(db: Executor, service: string, document: unknown): Promise<PolicyDocument> {
  const outcome = await validatePolicyForService(db, service, document);
  if (!outcome.document) {
    throw new DomainError("POLICY_INVALID", {
      issues: outcome.issues.map(issue => ({ path: issue.path, code: issue.code, message: issue.message })),
    });
  }
  return outcome.document;
}

const POLICY_UNIQUE = { iam_policies_scope_name_unique: "POLICY_NAME_TAKEN" } as const;

export async function createPolicy(
  tx: Transaction,
  actor: IamActor,
  organizationId: string,
  input: { service: string; name: string; document: unknown }
): Promise<PolicyView> {
  const document = await validDocument(tx, input.service, input.document);
  const documentHash = hashPolicyDocument(document);
  const [policy] = await mapUniqueViolation(
    () =>
      tx
        .insert(iamPolicies)
        .values({ organizationId, service: input.service, name: input.name.trim(), createdByUserId: actor.userId })
        .returning({ id: iamPolicies.id }),
    POLICY_UNIQUE
  );
  if (!policy) throw new Error("Policy insert returned no row");
  await tx
    .insert(iamPolicyVersions)
    .values({ policyId: policy.id, version: 1, document, documentHash, createdByUserId: actor.userId });
  await recordAudit(tx, {
    action: "iam.policy.created",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_policy",
    resourceId: policy.id,
    organizationId,
    service: input.service,
    metadata: { policyId: policy.id, version: 1, documentHash },
  });
  const created = await getPolicy(tx, policy.id);
  if (!created) throw new Error("Policy insert is not visible");
  return created;
}

export async function updatePolicy(
  tx: Transaction,
  actor: IamActor,
  policyId: string,
  patch: { name?: string; status?: PolicyStatus }
): Promise<PolicyView> {
  const [row] = await mapUniqueViolation(
    () =>
      tx
        .update(iamPolicies)
        .set({
          ...(patch.name === undefined ? {} : { name: patch.name.trim() }),
          ...(patch.status === undefined ? {} : { status: patch.status }),
          updatedAt: new Date(),
        })
        .where(eq(iamPolicies.id, policyId))
        .returning({ organizationId: iamPolicies.organizationId, service: iamPolicies.service }),
    POLICY_UNIQUE
  );
  if (!row) throw new DomainError("NOT_FOUND");
  const fields = Object.keys(patch).filter(field => patch[field as keyof typeof patch] !== undefined);
  await recordAudit(tx, {
    action: "iam.policy.updated",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_policy",
    resourceId: policyId,
    organizationId: row.organizationId,
    service: row.service,
    metadata: { policyId, fields: fields.toSorted().join(","), status: patch.status },
  });
  const policy = await getPolicy(tx, policyId);
  if (!policy) throw new Error("Policy update is not visible");
  return policy;
}

const versionColumns = {
  version: iamPolicyVersions.version,
  document: iamPolicyVersions.document,
  documentHash: iamPolicyVersions.documentHash,
  sourceVersion: iamPolicyVersions.sourceVersion,
  createdByUserId: iamPolicyVersions.createdByUserId,
  createdByName: user.name,
  createdAt: iamPolicyVersions.createdAt,
};

type VersionRow = {
  version: number;
  document: PolicyDocument;
  documentHash: string;
  sourceVersion: number | null;
  createdByUserId: string;
  createdByName: string;
  createdAt: Date;
};

function toVersion(row: VersionRow): PolicyVersionView {
  return {
    version: row.version,
    document: row.document,
    documentHash: row.documentHash,
    sourceVersion: row.sourceVersion,
    createdBy: { userId: row.createdByUserId, name: row.createdByName },
    createdAt: row.createdAt,
  };
}

/** Newest first. */
export async function listPolicyVersions(
  db: Executor,
  policyId: string,
  query: { cursor?: string; limit?: number }
): Promise<Page<PolicyVersionView>> {
  const limit = query.limit ?? 50;
  const after = decodeCursor(query.cursor, 1);
  const rows = await db
    .select(versionColumns)
    .from(iamPolicyVersions)
    .innerJoin(user, eq(user.id, iamPolicyVersions.createdByUserId))
    .where(
      and(
        eq(iamPolicyVersions.policyId, policyId),
        after ? lt(iamPolicyVersions.version, typeof after[0] === "number" ? after[0] : 0) : undefined
      )
    )
    .orderBy(desc(iamPolicyVersions.version))
    .limit(limit + 1);
  return toPage(rows, limit, toVersion, row => [row.version]);
}

export async function getPolicyVersion(
  db: Executor,
  policyId: string,
  version: number
): Promise<PolicyVersionView | null> {
  const [row] = await db
    .select(versionColumns)
    .from(iamPolicyVersions)
    .innerJoin(user, eq(user.id, iamPolicyVersions.createdByUserId))
    .where(and(eq(iamPolicyVersions.policyId, policyId), eq(iamPolicyVersions.version, version)))
    .limit(1);
  return row ? toVersion(row) : null;
}

/** Locks the policy row: concurrent writers queue, and the later one sees the version it lost to. */
async function lockForNewVersion(tx: Transaction, policyId: string, expectedVersion: number) {
  const [policy] = await tx.select().from(iamPolicies).where(eq(iamPolicies.id, policyId)).for("update");
  if (!policy) throw new DomainError("NOT_FOUND");
  if (policy.currentVersion !== expectedVersion) {
    throw new DomainError("POLICY_VERSION_CONFLICT", { detail: `The current version is ${policy.currentVersion}` });
  }
  return policy;
}

async function appendVersion(
  tx: Transaction,
  actor: IamActor,
  policy: typeof iamPolicies.$inferSelect,
  document: PolicyDocument,
  sourceVersion: number | null
): Promise<{ version: number; documentHash: string }> {
  const version = policy.currentVersion + 1;
  const documentHash = hashPolicyDocument(document);
  await tx
    .insert(iamPolicyVersions)
    .values({ policyId: policy.id, version, document, documentHash, sourceVersion, createdByUserId: actor.userId });
  await tx
    .update(iamPolicies)
    .set({ currentVersion: version, updatedAt: new Date() })
    .where(eq(iamPolicies.id, policy.id));
  return { version, documentHash };
}

export async function createPolicyVersion(
  tx: Transaction,
  actor: IamActor,
  policyId: string,
  input: { document: unknown; expectedVersion: number }
): Promise<PolicyView> {
  const policy = await lockForNewVersion(tx, policyId, input.expectedVersion);
  const document = await validDocument(tx, policy.service, input.document);
  const { version, documentHash } = await appendVersion(tx, actor, policy, document, null);
  await recordAudit(tx, {
    action: "iam.policy.version_created",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_policy",
    resourceId: policyId,
    organizationId: policy.organizationId,
    service: policy.service,
    metadata: { policyId, version, documentHash },
  });
  const updated = await getPolicy(tx, policyId);
  if (!updated) throw new Error("Policy version is not visible");
  return updated;
}

/**
 * Copies `targetVersion` into a new version (history is never rewritten). The document is
 * validated again: a catalogue entry deactivated since then makes the rollback fail closed.
 */
export async function rollbackPolicy(
  tx: Transaction,
  actor: IamActor,
  policyId: string,
  input: { targetVersion: number; expectedVersion: number }
): Promise<PolicyView> {
  const policy = await lockForNewVersion(tx, policyId, input.expectedVersion);
  const [target] = await tx
    .select({ document: iamPolicyVersions.document })
    .from(iamPolicyVersions)
    .where(and(eq(iamPolicyVersions.policyId, policyId), eq(iamPolicyVersions.version, input.targetVersion)));
  if (!target) throw new DomainError("NOT_FOUND", { detail: "Unknown target version" });
  const document = await validDocument(tx, policy.service, target.document);
  const { version } = await appendVersion(tx, actor, policy, document, input.targetVersion);
  await recordAudit(tx, {
    action: "iam.policy.rolled_back",
    outcome: "success",
    actor: { type: "user", userId: actor.userId },
    requestId: actor.requestId,
    resourceType: "iam_policy",
    resourceId: policyId,
    organizationId: policy.organizationId,
    service: policy.service,
    metadata: { policyId, version, targetVersion: input.targetVersion },
  });
  const updated = await getPolicy(tx, policyId);
  if (!updated) throw new Error("Policy rollback is not visible");
  return updated;
}
