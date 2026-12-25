// Policy attachments (spec 1.5, Org:admin). Attaching or detaching changes who the policy applies
// to: the policy's scope is invalidated.
import {
  AttachmentPageSchema,
  AttachmentParamsSchema,
  AttachmentSchema,
  CreateAttachmentSchema,
  CursorQuerySchema,
  PolicyParamsSchema,
} from "@neotamia/ntauth-contracts";
import {
  attachmentScope,
  createAttachment,
  detachAttachment,
  listAttachments,
  policyScope,
} from "@neotamia/ntauth-database/repositories/iam";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";
import { actorOf, mutateInOrganization, problems, requireOrgAdmin, scopeOrNotFound } from "./support";

export function attachmentRoutes(deps: RouteDependencies) {
  const { guards, db } = deps;
  return new Elysia({ name: "ntauth.routes.iam.attachments" })
    .get(
      "/policies/:policyId/attachments",
      {
        params: PolicyParamsSchema,
        query: CursorQuerySchema,
        response: { 200: AttachmentPageSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await guards.requireSession(request);
        const scope = await scopeOrNotFound(policyScope(db, params.policyId));
        await guards.requireOrgRole(request, scope.organizationId, "admin");
        return listAttachments(db, params.policyId, query);
      }
    )
    .post(
      "/policies/:policyId/attachments",
      {
        params: PolicyParamsSchema,
        body: CreateAttachmentSchema,
        response: { 201: AttachmentSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body, set }) => {
        await guards.requireSession(request);
        const scope = await scopeOrNotFound(policyScope(db, params.policyId));
        const access = await requireOrgAdmin(deps, request, scope.organizationId, {
          action: "iam.policy.attached",
          resourceType: "iam_attachment",
          service: scope.service,
        });
        const attachment = await mutateInOrganization(
          deps,
          access,
          tx => createAttachment(tx, actorOf(request, access), params.policyId, body.principal),
          () => [
            { kind: "policy", organizationId: scope.organizationId, service: scope.service, policyId: params.policyId },
          ]
        );
        set.status = 201;
        return attachment;
      }
    )
    .delete(
      "/attachments/:attachmentId",
      { params: AttachmentParamsSchema, response: problems, detail: routeAccess("Org:admin") },
      async ({ request, params, set }) => {
        await guards.requireSession(request);
        const scope = await scopeOrNotFound(attachmentScope(db, params.attachmentId));
        const access = await requireOrgAdmin(deps, request, scope.organizationId, {
          action: "iam.policy.detached",
          resourceType: "iam_attachment",
          resourceId: params.attachmentId,
          service: scope.service,
        });
        await mutateInOrganization(
          deps,
          access,
          tx => detachAttachment(tx, actorOf(request, access), params.attachmentId),
          () => [
            { kind: "policy", organizationId: scope.organizationId, service: scope.service, policyId: scope.policyId },
          ]
        );
        set.status = 204;
        return null;
      }
    );
}
