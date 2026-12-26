import { Elysia } from "elysia";
import { NTAuthError } from "./errors";
import type { NTAuthOptions } from "./options";
import type { NTAuthRequestContext, NTAuthVerifier } from "./types";
import { createNTAuthVerifier } from "./verifier";

/**
 * Elysia plugin: every route registered after `.use(ntauth(options))` (and on the returned instance)
 * requires a valid NTAuth access token and receives `auth` (an `NTAuthRequestContext`) in its
 * context. `NTAuthError` thrown by the plugin or by `auth.authorize()` is answered as an RFC 9457
 * problem with its `WWW-Authenticate` challenge. `ntauthVerifier` is decorated so the service can
 * call `invalidate()`.
 */
export function ntauth(options: NTAuthOptions) {
  const verifier: NTAuthVerifier = createNTAuthVerifier(options);
  // Elysia 2 runs `derive` after validation. Authentication runs in the transform phase, before
  // validation, so an anonymous caller never learns about a route's schemas; `derive` only exposes
  // the result, typed.
  const contexts = new WeakMap<Request, NTAuthRequestContext>();

  // No plugin `name`: Elysia would deduplicate two instances configured for different services.
  return new Elysia()
    .decorate("ntauthVerifier", verifier)
    .onError("plugin", ({ error }) => {
      if (error instanceof NTAuthError) return error.toResponse();
    })
    .onTransform("plugin", async ({ request }) => {
      contexts.set(request, await verifier.authenticate(request));
    })
    .derive("plugin", ({ request }) => {
      const auth = contexts.get(request);
      if (!auth) throw new NTAuthError("AUTHENTICATION_REQUIRED");
      return { auth };
    });
}
