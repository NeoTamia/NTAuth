// Owned by lot L3: services, catalogue, grants, groups, policies, attachments, effective policies.
// Keep the name and the factory signature: registry.ts composes it.
import { Elysia } from "elysia";
import { createEffectivePolicyCache } from "../../iam/cache";
import type { RouteDependencies } from "../dependencies";
import { attachmentRoutes } from "./attachments";
import { effectivePolicyRoutes } from "./effective";
import { grantRoutes } from "./grants";
import { groupRoutes } from "./groups";
import { policyRoutes } from "./policies";
import { serviceRoutes } from "./services";

export function iamRoutes(deps: RouteDependencies) {
  const cache = createEffectivePolicyCache({
    redis: deps.redis,
    db: deps.db,
    logger: deps.logger,
    metrics: deps.metrics,
  });
  return new Elysia({ name: "ntauth.routes.iam", prefix: "/api/v1" })
    .use(serviceRoutes(deps))
    .use(grantRoutes(deps))
    .use(groupRoutes(deps))
    .use(policyRoutes(deps))
    .use(attachmentRoutes(deps))
    .use(effectivePolicyRoutes(deps, cache));
}
