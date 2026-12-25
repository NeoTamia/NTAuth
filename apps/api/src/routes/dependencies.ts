// What every lot's routes receive (frozen with registry.ts). Lots add nothing here: a new shared
// dependency goes through the integrator.
import type { Logger, MetricsRegistry } from "@neotamia/ntauth-observability";
import type { Database, Keyring } from "@neotamia/ntauth-database";
import type { IamInvalidation } from "@neotamia/ntauth-database/repositories/iam";
import type { RedisClient } from "bun";
import type { AccessTokenVerifier } from "../auth/access-token";
import type { Auth } from "../auth/better-auth";
import type { Guards } from "../http/guards";
import type { Clock } from "../http/request-context";

export interface RouteDependencies {
  db: Database;
  auth: Auth;
  guards: Guards;
  clock: Clock;
  keyring: Keyring;
  redis: RedisClient;
  logger: Logger;
  metrics: MetricsRegistry;
  /** Issuer and public origin (SEC-01): build public URLs from these, never from the request. */
  authBaseUrl: string;
  publicOrigin: string;
  iamInvalidation: IamInvalidation;
  accessTokenVerifier: AccessTokenVerifier;
}
