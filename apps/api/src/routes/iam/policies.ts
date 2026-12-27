// Versioned policies of an organization (spec 1.5, Org:admin). Any change to what a policy grants
// (new version, rollback, status, name) invalidates its (organization, service) scope.
import {
  CreatePolicySchema,
  CreatePolicyVersionSchema,
  CursorQuerySchema,
  OrganizationParamsSchema,
  PolicyListQuerySchema,
  PolicyPageSchema,
  PolicyParamsSchema,
  PolicySchema,
  PolicyValidationResultSchema,
  PolicyVersionPageSchema,
  PolicyVersionParamsSchema,
  PolicyVersionSchema,
  RollbackPolicySchema,
  UpdatePolicySchema,
  ValidatePolicySchema,
} from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import {
  createPolicy,
  createPolicyVersion,
  getPolicy,
  getPolicyVersion,
  listPolicies,
  listPolicyVersions,
  policyScope,
  rollbackPolicy,
  updatePolicy,
  validatePolicyForService,
  type PolicyView,
} from "@neotamia/ntauth-database/repositories/iam";
import { sql } from "drizzle-orm";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";
import { actorOf, mutateInOrganization, problems, requireOrgAdmin, scopeOrNotFound } from "./support";

type PolicyAction = "iam.policy.updated" | "iam.policy.version_created" | "iam.policy.rolled_back";

const policyInvalidation = (policy: PolicyView) => [
  { kind: "policy" as const, organizationId: policy.organizationId, service: policy.service, policyId: policy.id },
];

export function policyRoutes(deps: RouteDependencies) {
  const { guards, db } = deps;

  /** Reads need the role only; mutations also audit a refusal under `action`. */
  async function policyAdmin(request: Request, policyId: string, action?: PolicyAction) {
    await guards.requireSession(request);
    const scope = await scopeOrNotFound(policyScope(db, policyId));
    const access = action
      ? await requireOrgAdmin(deps, request, scope.organizationId, {
          action,
          resourceType: "iam_policy",
          resourceId: policyId,
          service: scope.service,
        })
      : await guards.requireOrgRole(request, scope.organizationId, "admin");
    return { access, scope };
  }

  return new Elysia({ name: "ntauth.routes.iam.policies" })
    .post(
      "/policies/validate",
      {
        body: ValidatePolicySchema,
        response: { 200: PolicyValidationResultSchema, ...problems },
        // Read-only check of a draft: nothing changes, so nothing is audited.
        detail: { ...routeAccess("Org:admin"), "x-ntauth-audit": "none" },
      },
      async ({ request, body }) => {
        const actor = await guards.requireSession(request);
        // Org:admin without an organization parameter: owner or admin of at least one active
        // organization, or an elevated platform administrator.
        const rows = await db.execute<{ administers: boolean }>(sql`
          select exists(
            select 1 from organization_members m
            join organizations o on o.id = m.organization_id and o.status = 'active'
            where m.user_id = ${actor.userId} and m.status = 'active' and m.role in ('owner', 'admin')
          ) as administers
        `);
        if (rows[0]?.administers !== true) {
          if (!actor.platformAdmin) throw new DomainError("FORBIDDEN");
          await guards.requirePlatformAdmin(request);
        }
        const outcome = await validatePolicyForService(db, body.service, body.document);
        return {
          valid: outcome.valid,
          issues: outcome.issues
            .slice(0, 200)
            .map(issue => ({ path: issue.path.slice(0, 512), code: issue.code, message: issue.message })),
        };
      }
    )
    .get(
      "/organizations/:orgId/policies",
      {
        params: OrganizationParamsSchema,
        query: PolicyListQuerySchema,
        response: { 200: PolicyPageSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await guards.requireOrgRole(request, params.orgId, "admin");
        return listPolicies(db, params.orgId, query);
      }
    )
    .post(
      "/organizations/:orgId/policies",
      {
        params: OrganizationParamsSchema,
        body: CreatePolicySchema,
        response: { 201: PolicySchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body, set }) => {
        const access = await requireOrgAdmin(deps, request, params.orgId, {
          action: "iam.policy.created",
          resourceType: "iam_policy",
          service: body.service,
        });
        // A new policy has no attachment yet: no effective policy changes.
        const policy = await mutateInOrganization(deps, access, tx =>
          createPolicy(tx, actorOf(request, access), params.orgId, body)
        );
        set.status = 201;
        return policy;
      }
    )
    .get(
      "/policies/:policyId",
      { params: PolicyParamsSchema, response: { 200: PolicySchema, ...problems }, detail: routeAccess("Org:admin") },
      async ({ request, params }) => {
        await policyAdmin(request, params.policyId);
        return scopeOrNotFound(getPolicy(db, params.policyId));
      }
    )
    .patch(
      "/policies/:policyId",
      {
        params: PolicyParamsSchema,
        body: UpdatePolicySchema,
        response: { 200: PolicySchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body }) => {
        const { access } = await policyAdmin(request, params.policyId, "iam.policy.updated");
        return mutateInOrganization(
          deps,
          access,
          tx => updatePolicy(tx, actorOf(request, access), params.policyId, body),
          policyInvalidation
        );
      }
    )
    .get(
      "/policies/:policyId/versions",
      {
        params: PolicyParamsSchema,
        query: CursorQuerySchema,
        response: { 200: PolicyVersionPageSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await policyAdmin(request, params.policyId);
        return listPolicyVersions(db, params.policyId, query);
      }
    )
    .get(
      "/policies/:policyId/versions/:version",
      {
        params: PolicyVersionParamsSchema,
        response: { 200: PolicyVersionSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params }) => {
        await policyAdmin(request, params.policyId);
        return scopeOrNotFound(getPolicyVersion(db, params.policyId, params.version));
      }
    )
    .post(
      "/policies/:policyId/versions",
      {
        params: PolicyParamsSchema,
        body: CreatePolicyVersionSchema,
        response: { 201: PolicySchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body, set }) => {
        const { access } = await policyAdmin(request, params.policyId, "iam.policy.version_created");
        const policy = await mutateInOrganization(
          deps,
          access,
          tx => createPolicyVersion(tx, actorOf(request, access), params.policyId, body),
          policyInvalidation
        );
        set.status = 201;
        return policy;
      }
    )
    .post(
      "/policies/:policyId/rollback",
      {
        params: PolicyParamsSchema,
        body: RollbackPolicySchema,
        response: { 201: PolicySchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body, set }) => {
        const { access } = await policyAdmin(request, params.policyId, "iam.policy.rolled_back");
        const policy = await mutateInOrganization(
          deps,
          access,
          tx => rollbackPolicy(tx, actorOf(request, access), params.policyId, body),
          policyInvalidation
        );
        set.status = 201;
        return policy;
      }
    );
}
