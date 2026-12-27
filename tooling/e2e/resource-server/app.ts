// Test resource server (spec 6.3, L5): the smallest NTScout-like API, protected by the plugin.
// `GET /reports/:id` needs the `ntscout:access` scope and an `ntscout:report:read` permission on
// `ntscout:report:<id>`. Used by the plugin's unit tests, the API integration test and, after the
// integration phase, the browser end-to-end suite.
//
// `tooling/` is not a workspace, so it resolves no package by name: the package is imported from its
// sources, and the routes hang off the Elysia instance `ntauth()` returns instead of importing Elysia.
import { ntauth, type NTAuthOptions } from "../../../packages/elysia-auth/src/index";

export const REPORT_READ = "ntscout:report:read";

export function createResourceServer(options: Omit<NTAuthOptions, "audience" | "service"> & Partial<NTAuthOptions>) {
  return ntauth({
    audience: "urn:neotamia:service:ntscout",
    service: "ntscout",
    requiredScopes: ["ntscout:access"],
    ...options,
  }).get("/reports/:id", ({ auth, params }) => {
    auth.authorize(REPORT_READ, `ntscout:report:${params.id}`);
    return { id: params.id, organizationId: auth.organizationId, readBy: auth.subject };
  });
}
