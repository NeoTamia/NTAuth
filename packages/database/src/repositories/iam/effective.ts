// Effective policies of a subject in (organization, service), spec 1.3 and v1
// `docs/iam/effective-policies.md`. Resolved by one SQL statement: a single statement reads one
// snapshot, which gives the consistency of the v1 REPEATABLE READ transaction without its extra
// round trips on the hot path (SEC-14).
import type { PolicyDocument, PolicyStatement } from "@neotamia/permissions";
import { sql } from "drizzle-orm";
import type { Executor } from "../../client";
import type { OrganizationRole } from "@neotamia/ntauth-contracts";
import { canonicalJson, compareText, sha256Hex } from "./shared";

export interface EffectivePolicyEntry {
  id: string;
  name: string;
  version: number;
  documentHash: string;
  statements: PolicyStatement[];
}

export type EffectivePolicySource =
  { type: "user" } | { type: "role"; role: OrganizationRole } | { type: "group"; groupId: string; groupName: string };

export interface EffectivePoliciesResult {
  etag: string;
  organizationId: string;
  service: string;
  subjectUserId: string;
  policies: EffectivePolicyEntry[];
  statements: PolicyStatement[];
  conditionContext: {
    user: { id: string; name: string; email: string; email_verified: boolean };
    organization: { id: string; slug: string; role: OrganizationRole };
    service: { key: string };
  };
}

export interface EffectivePoliciesWithSources extends EffectivePoliciesResult {
  /** Policy ID to the paths that attach it to the subject (admin view, spec 5.4). */
  sources: Record<string, EffectivePolicySource[]>;
}

interface ResolutionRow {
  user_id: string;
  user_name: string;
  email: string;
  email_verified: boolean;
  organization_id: string;
  slug: string;
  role: OrganizationRole;
  has_grant: boolean;
  policies: {
    id: string;
    name: string;
    version: number;
    document_hash: string;
    document: PolicyDocument;
    sources: {
      type: "user" | "role" | "group";
      role: OrganizationRole | null;
      group_id: string | null;
      group_name: string | null;
    }[];
  }[];
}

/**
 * Strong ETag of a response: SHA-256 of the canonical JSON of everything the body carries, so the
 * same representation always has the same validator and any visible change produces a new one.
 */
export function effectivePoliciesEtag(body: Omit<EffectivePoliciesResult, "etag">): string {
  return `"${sha256Hex(canonicalJson(body))}"`;
}

/**
 * Checks, in this order (all in one snapshot): user, membership and organization active; service
 * active; an active service grant; then the active policies at their current version attached to
 * the user, the user's role or one of the user's groups in the organization. Returns null when the
 * subject has no access to the organization or the service (the caller answers 403 or 404); an
 * active member without a grant gets empty lists.
 */
export async function resolveEffectivePoliciesWithSources(
  db: Executor,
  subject: { userId: string; organizationId: string; service: string }
): Promise<EffectivePoliciesWithSources | null> {
  const rows = await db.execute<ResolutionRow>(sql`
    with subject as (
      select u.id as user_id, u.name as user_name, u.email, u.email_verified,
        o.id as organization_id, o.slug, m.role,
        exists(
          select 1 from service_grants g
          where g.organization_id = m.organization_id and g.user_id = m.user_id
            and g.service = s.key and g.status = 'active'
        ) as has_grant
      from organization_members m
      join organizations o on o.id = m.organization_id and o.status = 'active'
      join "user" u on u.id = m.user_id and u.status = 'active'
      join services s on s.key = ${subject.service} and s.status = 'active'
      where m.organization_id = ${subject.organizationId}::uuid and m.user_id = ${subject.userId}
        and m.status = 'active'
    ),
    attached as (
      select p.id, p.name, v.version, v.document_hash, v.document, a.principal_type,
        a.principal_role, a.principal_group_id, g.name as group_name
      from subject sub
      join iam_policy_attachments a on a.organization_id = sub.organization_id and a.detached_at is null
      join iam_policies p on p.id = a.policy_id and p.organization_id = sub.organization_id
        and p.service = ${subject.service} and p.status = 'active'
      join iam_policy_versions v on v.policy_id = p.id and v.version = p.current_version
      left join iam_groups g on g.id = a.principal_group_id and g.organization_id = sub.organization_id
      where sub.has_grant and (
        (a.principal_type = 'user' and a.principal_user_id = sub.user_id)
        or (a.principal_type = 'role' and a.principal_role = sub.role)
        or (a.principal_type = 'group' and exists(
          select 1 from iam_group_members gm
          where gm.group_id = a.principal_group_id and gm.organization_id = sub.organization_id
            and gm.user_id = sub.user_id
        ))
      )
    )
    select sub.*, coalesce((
      select json_agg(json_build_object(
        'id', grouped.id, 'name', grouped.name, 'version', grouped.version,
        'document_hash', grouped.document_hash, 'document', grouped.document, 'sources', grouped.sources
      ))
      from (
        select id, name, version, document_hash, document, json_agg(json_build_object(
          'type', principal_type, 'role', principal_role, 'group_id', principal_group_id, 'group_name', group_name
        )) as sources
        from attached
        group by id, name, version, document_hash, document
      ) grouped
    ), '[]'::json) as policies
    from subject sub
  `);
  const row = rows[0];
  if (!row) return null;

  // Deduplicated by the GROUP BY above; sorted by name then ID in code-point order (stable ETag).
  const ordered = [...row.policies].toSorted(
    (left, right) => compareText(left.name, right.name) || compareText(left.id, right.id)
  );
  const policies: EffectivePolicyEntry[] = ordered.map(policy => ({
    id: policy.id,
    name: policy.name,
    version: policy.version,
    documentHash: policy.document_hash,
    statements: policy.document.statements,
  }));
  const body: Omit<EffectivePoliciesResult, "etag"> = {
    organizationId: row.organization_id,
    service: subject.service,
    subjectUserId: row.user_id,
    policies,
    statements: policies.flatMap(policy => policy.statements),
    conditionContext: {
      user: { id: row.user_id, name: row.user_name, email: row.email, email_verified: row.email_verified },
      organization: { id: row.organization_id, slug: row.slug, role: row.role },
      service: { key: subject.service },
    },
  };
  const sources: Record<string, EffectivePolicySource[]> = {};
  for (const policy of ordered) {
    sources[policy.id] = policy.sources
      .map((source): EffectivePolicySource => {
        if (source.type === "role" && source.role) return { type: "role", role: source.role };
        if (source.type === "group" && source.group_id) {
          return { type: "group", groupId: source.group_id, groupName: source.group_name ?? "" };
        }
        return { type: "user" };
      })
      .toSorted((left, right) => compareText(canonicalJson(left), canonicalJson(right)));
  }
  return { etag: effectivePoliciesEtag(body), ...body, sources };
}

/** Effective policies without the admin-only sources (hot path, cached response). */
export async function resolveEffectivePolicies(
  db: Executor,
  subject: { userId: string; organizationId: string; service: string }
): Promise<EffectivePoliciesResult | null> {
  const resolved = await resolveEffectivePoliciesWithSources(db, subject);
  if (!resolved) return null;
  const { sources: _sources, ...result } = resolved;
  return result;
}

export interface MemberEffectivePoliciesResult {
  organizationId: string;
  service: string;
  subjectUserId: string;
  access: "granted" | "no_grant" | "inactive";
  grantStatus: "active" | "inactive" | "revoked" | null;
  policies: (EffectivePolicyEntry & { sources: EffectivePolicySource[] })[];
  statements: PolicyStatement[];
}

/**
 * Admin view of a member's effective policies with their origin (spec 5.4). Null when the user
 * has no membership row in the organization or the service does not exist (the route answers 404).
 */
export async function resolveMemberEffectivePolicies(
  db: Executor,
  subject: { userId: string; organizationId: string; service: string }
): Promise<MemberEffectivePoliciesResult | null> {
  const rows = await db.execute<{
    active: boolean;
    grant_status: "active" | "inactive" | "revoked" | null;
  }>(sql`
    select (m.status = 'active' and u.status = 'active' and o.status = 'active' and s.status = 'active') as active,
      (
        select g.status from service_grants g
        where g.organization_id = m.organization_id and g.user_id = m.user_id and g.service = s.key
        order by (g.status = 'revoked'), g.created_at desc
        limit 1
      ) as grant_status
    from organization_members m
    join organizations o on o.id = m.organization_id
    join "user" u on u.id = m.user_id
    join services s on s.key = ${subject.service}
    where m.organization_id = ${subject.organizationId}::uuid and m.user_id = ${subject.userId}
  `);
  const row = rows[0];
  if (!row) return null;
  const empty = {
    organizationId: subject.organizationId,
    service: subject.service,
    subjectUserId: subject.userId,
    grantStatus: row.grant_status,
    policies: [],
    statements: [],
  };
  if (!row.active) return { ...empty, access: "inactive" };
  if (row.grant_status !== "active") return { ...empty, access: "no_grant" };
  const resolved = await resolveEffectivePoliciesWithSources(db, subject);
  // A concurrent change between both reads: report what the resolver saw.
  if (!resolved) return { ...empty, access: "inactive" };
  return {
    ...empty,
    access: "granted",
    policies: resolved.policies.map(policy => ({ ...policy, sources: resolved.sources[policy.id] ?? [] })),
    statements: resolved.statements,
  };
}
