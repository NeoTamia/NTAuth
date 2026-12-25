// Service grants of an organization (spec 1.5, Org:admin). A grant change alters what the member
// may enter, so it invalidates the member's cached effective policies.
import {
  CreateServiceGrantSchema,
  OrganizationParamsSchema,
  ServiceGrantPageSchema,
  ServiceGrantParamsSchema,
  ServiceGrantQuerySchema,
  ServiceGrantSchema,
  UpdateServiceGrantSchema,
} from "@neotamia/ntauth-contracts";
import {
  createServiceGrant,
  listServiceGrants,
  revokeServiceGrant,
  serviceGrantScope,
  updateServiceGrantStatus,
} from "@neotamia/ntauth-database/repositories/iam";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";
import { actorOf, mutateInOrganization, problems, requireOrgAdmin, scopeOrNotFound } from "./support";

export function grantRoutes(deps: RouteDependencies) {
  const { guards, db } = deps;
  return new Elysia({ name: "ntauth.routes.iam.grants" })
    .get(
      "/organizations/:orgId/service-grants",
      {
        params: OrganizationParamsSchema,
        query: ServiceGrantQuerySchema,
        response: { 200: ServiceGrantPageSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await guards.requireOrgRole(request, params.orgId, "admin");
        return listServiceGrants(db, params.orgId, query);
      }
    )
    .post(
      "/organizations/:orgId/service-grants",
      {
        params: OrganizationParamsSchema,
        body: CreateServiceGrantSchema,
        response: { 201: ServiceGrantSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body, set }) => {
        const access = await requireOrgAdmin(deps, request, params.orgId, {
          action: "service_grant.created",
          resourceType: "service_grant",
          service: body.service,
        });
        const grant = await mutateInOrganization(
          deps,
          access,
          tx => createServiceGrant(tx, actorOf(request, access), params.orgId, body),
          created => [{ kind: "member", organizationId: created.organizationId, userId: created.user.userId }]
        );
        set.status = 201;
        return grant;
      }
    )
    .patch(
      "/service-grants/:grantId",
      {
        params: ServiceGrantParamsSchema,
        body: UpdateServiceGrantSchema,
        response: { 200: ServiceGrantSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body }) => {
        await guards.requireSession(request);
        const scope = await scopeOrNotFound(serviceGrantScope(db, params.grantId));
        const access = await requireOrgAdmin(deps, request, scope.organizationId, {
          action: "service_grant.updated",
          resourceType: "service_grant",
          resourceId: params.grantId,
          service: scope.service,
        });
        return mutateInOrganization(
          deps,
          access,
          tx => updateServiceGrantStatus(tx, actorOf(request, access), params.grantId, body.status),
          grant => [{ kind: "member", organizationId: grant.organizationId, userId: grant.user.userId }]
        );
      }
    )
    .delete(
      "/service-grants/:grantId",
      { params: ServiceGrantParamsSchema, response: problems, detail: routeAccess("Org:admin") },
      async ({ request, params, set }) => {
        await guards.requireSession(request);
        const scope = await scopeOrNotFound(serviceGrantScope(db, params.grantId));
        const access = await requireOrgAdmin(deps, request, scope.organizationId, {
          action: "service_grant.revoked",
          resourceType: "service_grant",
          resourceId: params.grantId,
          service: scope.service,
        });
        await mutateInOrganization(
          deps,
          access,
          tx => revokeServiceGrant(tx, actorOf(request, access), params.grantId),
          ({ grant }) => [{ kind: "member", organizationId: grant.organizationId, userId: grant.user.userId }]
        );
        set.status = 204;
        return null;
      }
    );
}
