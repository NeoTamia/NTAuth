// Owned by lot L2: audit reads and export (P10). The scope depends on who reads: an elevated
// platform administrator sees everything, an owner or admin their organizations, a service owner
// their services. Another organization's audit answers 404 (SEC-29).
import {
  AUDIT_EXPORT_TRUNCATED_HEADER,
  AuditExportQuerySchema,
  AuditPageSchema,
  AuditQuerySchema,
  AuditScopesSchema,
} from "@neotamia/ntauth-contracts";
import { DomainError, recordAudit } from "@neotamia/ntauth-database";
import {
  allAuditScopes,
  auditScopesOf,
  exportAuditEvents,
  listAuditEvents,
  type AuditQueryInput,
  type AuditReadScope,
} from "@neotamia/ntauth-database/repositories/organizations";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { routeAccess } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";

export function auditRoutes(deps: RouteDependencies) {
  const { db, guards, clock } = deps;

  async function readScope(
    request: Request,
    query: AuditQueryInput
  ): Promise<{ scope: AuditReadScope; userId: string }> {
    const actor = await guards.requireSession(request);
    const own = await auditScopesOf(db, actor.userId);
    const organizationIds = own.organizations.map(organization => organization.id);
    const ownsService = query.service !== undefined && own.services.includes(query.service);
    const covered = query.organizationId
      ? organizationIds.includes(query.organizationId) || ownsService
      : query.service
        ? ownsService
        : !actor.platformAdmin;
    if (!covered) {
      if (actor.platformAdmin) {
        await guards.requirePlatformAdmin(request);
        return { scope: { kind: "platform" }, userId: actor.userId };
      }
      throw new DomainError(query.organizationId ? "NOT_FOUND" : "FORBIDDEN");
    }
    if (organizationIds.length === 0 && own.services.length === 0) throw new DomainError("FORBIDDEN");
    return { scope: { kind: "limited", organizationIds, services: own.services }, userId: actor.userId };
  }

  return (
    new Elysia({ name: "ntauth.routes.audit", prefix: "/api/v1" })
      .get(
        "/audit-events",
        { query: AuditQuerySchema, response: AuditPageSchema, detail: routeAccess("Session") },
        async ({ request, query }) => {
          const { scope } = await readScope(request, query);
          return listAuditEvents(db, scope, query, clock.now());
        }
      )
      // NDJSON, newest first, at most 10 000 lines; the truncation header says whether more matched.
      .get(
        "/audit-events/export",
        { query: AuditExportQuerySchema, response: { 200: Type.String() }, detail: routeAccess("Session") },
        async ({ request, query, set }) => {
          const { scope, userId } = await readScope(request, query);
          const { events, truncated } = await exportAuditEvents(db, scope, query, clock.now());
          await recordAudit(db, {
            action: "audit.exported",
            outcome: "success",
            actor: { type: "user", userId },
            requestId: requestIdOf(request),
            resourceType: "audit_event",
            organizationId: query.organizationId ?? null,
            service: query.service ?? null,
            metadata: { rows: events.length, truncated },
          });
          set.headers["content-type"] = "application/x-ndjson; charset=utf-8";
          set.headers["content-disposition"] = 'attachment; filename="audit-events.ndjson"';
          set.headers[AUDIT_EXPORT_TRUNCATED_HEADER] = String(truncated);
          return events.map(event => JSON.stringify(event)).join("\n") + (events.length > 0 ? "\n" : "");
        }
      )
      .get(
        "/audit-events/scopes",
        { response: AuditScopesSchema, detail: routeAccess("Session") },
        async ({ request }) => {
          const actor = await guards.requireSession(request);
          const platform = actor.platformAdmin && guards.isElevated(actor);
          const scopes = platform ? await allAuditScopes(db) : await auditScopesOf(db, actor.userId);
          // `platform` announces the capability; reading platform-wide still asks for the elevation.
          return { platform: actor.platformAdmin, organizations: scopes.organizations, services: scopes.services };
        }
      )
  );
}
