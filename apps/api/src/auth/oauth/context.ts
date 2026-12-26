// Runtime dependencies of the OAuth hooks. `createOAuthExtension()` runs before the database and the
// app exist (runtime.ts, frozen), so the Better Auth plugin carries an unbound slot that
// `oauthRoutes(deps)` fills when the app is composed. Until then every hook fails closed.
import type { Database } from "@neotamia/ntauth-database";
import type { Logger } from "@neotamia/ntauth-observability";
import type { BetterAuthPlugin } from "better-auth";
import type { RedisClient } from "bun";
import type { Auth } from "../better-auth";
import type { Clock } from "../../http/request-context";
import { createNTAuthAccessTokenVerifier, type NTAuthAccessTokenVerifier } from "./verifier";

export interface OAuthRuntimeDependencies {
  db: Database;
  auth: Auth;
  clock: Clock;
  logger: Logger;
  redis: RedisClient;
  /** Canonical issuer (`AUTH_BASE_URL`, SEC-01). */
  authBaseUrl: string;
  publicOrigin: string;
}

export interface OAuthRuntime extends OAuthRuntimeDependencies {
  verifier: NTAuthAccessTokenVerifier;
}

/** Better Auth hooks NTAuth implements, as reported to an observer (SEC-13 hook journal test). */
export type OAuthHookName = "shouldRedirect" | "consentReferenceId" | "accessTokenClaims";
export type OAuthHookObserver = (hook: OAuthHookName, detail: Record<string, unknown>) => void;

export class OAuthBinding {
  #runtime: OAuthRuntime | undefined;
  #observer: OAuthHookObserver | undefined;

  bind(deps: OAuthRuntimeDependencies): OAuthRuntime {
    this.#runtime = {
      ...deps,
      verifier: createNTAuthAccessTokenVerifier({ db: deps.db, issuer: deps.authBaseUrl, clock: deps.clock }),
    };
    return this.#runtime;
  }

  /** Test seam: called with each hook invocation and what it decided. */
  observe(observer: OAuthHookObserver | undefined): void {
    this.#observer = observer;
  }

  notify(hook: OAuthHookName, detail: Record<string, unknown>): void {
    this.#observer?.(hook, detail);
  }

  get bound(): boolean {
    return this.#runtime !== undefined;
  }

  get runtime(): OAuthRuntime {
    if (!this.#runtime) throw new Error("The OAuth extension is not bound to the API runtime");
    return this.#runtime;
  }
}

const bindings = new WeakMap<BetterAuthPlugin, OAuthBinding>();

export function registerBinding(plugin: BetterAuthPlugin, binding: OAuthBinding): void {
  bindings.set(plugin, binding);
}

/** The binding of the OAuth extension mounted in `auth`, if the extension is there. */
export function oauthBindingOf(auth: Auth): OAuthBinding | undefined {
  for (const plugin of auth.options.plugins ?? []) {
    const binding = bindings.get(plugin);
    if (binding) return binding;
  }
  return undefined;
}
