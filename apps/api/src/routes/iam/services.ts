// Services and their catalogue (spec 1.5): reads for any session, service creation and ownership
// for elevated platform administrators, catalogue writes for the service owner.
import {
  ApiProblemSchema,
  CatalogEntryParamsSchema,
  CatalogEntrySchema,
  CatalogPageSchema,
  CatalogQuerySchema,
  CreateCatalogEntrySchema,
  CreateServiceSchema,
  CursorQuerySchema,
  ServicePageSchema,
  ServiceParamsSchema,
  ServiceSchema,
  UpdateCatalogEntrySchema,
  UpdateServiceSchema,
} from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import {
  catalogEntryService,
  createCatalogEntry,
  createService,
  getService,
  listCatalog,
  listServices,
  organizationsUsingService,
  updateCatalogEntry,
  updateService,
} from "@neotamia/ntauth-database/repositories/iam";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";
import { actorOf, authorizeAudited, mutate, problems, scopeOrNotFound } from "./support";

export function serviceRoutes(deps: RouteDependencies) {
  const { guards, db } = deps;
  return new Elysia({ name: "ntauth.routes.iam.services" })
    .get(
      "/services",
      { query: CursorQuerySchema, response: { 200: ServicePageSchema, ...problems }, detail: routeAccess("Session") },
      async ({ request, query }) => {
        await guards.requireSession(request);
        return listServices(db, query);
      }
    )
    .get(
      "/services/:serviceKey",
      {
        params: ServiceParamsSchema,
        // Only the 404 is documented: the catalogue page shows "not found" on it (docs/v2/app-type.md).
        response: { 200: ServiceSchema, 404: ApiProblemSchema },
        detail: routeAccess("Session"),
      },
      async ({ request, params }) => {
        // Same rights as the list: any session reads the services.
        await guards.requireSession(request);
        return scopeOrNotFound(getService(db, params.serviceKey));
      }
    )
    .post(
      "/services",
      { body: CreateServiceSchema, response: { 201: ServiceSchema, ...problems }, detail: routeAccess("PA") },
      async ({ request, body, set }) => {
        const actor = await authorizeAudited(
          deps,
          request,
          { action: "service.created", resourceType: "service", resourceId: body.key, service: body.key },
          () => guards.requirePlatformAdmin(request)
        );
        const service = await mutate(deps, tx => createService(tx, actorOf(request, actor), body));
        set.status = 201;
        return service;
      }
    )
    .patch(
      "/services/:serviceKey",
      {
        params: ServiceParamsSchema,
        body: UpdateServiceSchema,
        response: { 200: ServiceSchema, ...problems },
        detail: routeAccess("SvcOwner"),
      },
      async ({ request, params, body }) => {
        const key = params.serviceKey;
        const access = await authorizeAudited(
          deps,
          request,
          { action: "service.updated", resourceType: "service", resourceId: key, service: key },
          async () => {
            const owner = await guards.requireServiceOwner(request, key);
            // The owner renames; ownership and status (which cuts every organization off) stay
            // with elevated platform administrators, even when they also own the service.
            if ((body.ownerUserId !== undefined || body.status !== undefined) && owner.via === "owner") {
              return { actor: await guards.requirePlatformAdmin(request) };
            }
            return owner;
          }
        );
        const result = await mutate(
          deps,
          tx => updateService(tx, actorOf(request, access.actor), key, body),
          async ({ statusChanged }) =>
            statusChanged
              ? (await organizationsUsingService(db, key)).map(organizationId => ({
                  kind: "scope" as const,
                  organizationId,
                  service: key,
                }))
              : []
        );
        return result.service;
      }
    )
    .get(
      "/services/:serviceKey/catalog",
      {
        params: ServiceParamsSchema,
        query: CatalogQuerySchema,
        response: { 200: CatalogPageSchema, ...problems },
        detail: routeAccess("Session"),
      },
      async ({ request, params, query }) => {
        await guards.requireSession(request);
        await scopeOrNotFound(getService(db, params.serviceKey));
        return listCatalog(db, params.serviceKey, query);
      }
    )
    .post(
      "/services/:serviceKey/catalog",
      {
        params: ServiceParamsSchema,
        body: CreateCatalogEntrySchema,
        response: { 201: CatalogEntrySchema, ...problems },
        detail: routeAccess("SvcOwner"),
      },
      async ({ request, params, body, set }) => {
        const key = params.serviceKey;
        const access = await authorizeAudited(
          deps,
          request,
          { action: "catalog.entry.created", resourceType: "catalog_entry", service: key },
          () => guards.requireServiceOwner(request, key)
        );
        const entry = await mutate(deps, tx => createCatalogEntry(tx, actorOf(request, access.actor), key, body));
        set.status = 201;
        return entry;
      }
    )
    .patch(
      "/catalog-entries/:entryId",
      {
        params: CatalogEntryParamsSchema,
        body: UpdateCatalogEntrySchema,
        response: { 200: CatalogEntrySchema, ...problems },
        detail: routeAccess("SvcOwner"),
      },
      async ({ request, params, body }) => {
        await guards.requireSession(request);
        const service = await catalogEntryService(db, params.entryId);
        if (service === null) throw new DomainError("NOT_FOUND");
        const access = await authorizeAudited(
          deps,
          request,
          { action: "catalog.entry.updated", resourceType: "catalog_entry", resourceId: params.entryId, service },
          () => guards.requireServiceOwner(request, service)
        );
        return mutate(deps, tx => updateCatalogEntry(tx, actorOf(request, access.actor), params.entryId, body));
      }
    );
}
