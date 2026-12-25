# Integrating a resource server with `@neotamia/elysia-auth`

This guide is for the maintainers of a NeoTamia service (NTScout first) that receives NTAuth access
tokens. The package README (`packages/elysia-auth/README.md`) documents the API; this page covers what
has to be in place on both sides and how to run it.

## 1. What NTAuth must know about the service

A platform admin (or the NTScout seed of the OAuth lot, `packages/database/src/seed-ntscout.ts`) registers:

| NTAuth object               | NTScout value                                         | Why the plugin needs it                                |
| --------------------------- | ----------------------------------------------------- | ------------------------------------------------------ |
| IAM service                 | key `ntscout`, actions and resources in its catalogue | `service` option; statements are checked against it    |
| OAuth resource (audience)   | `urn:neotamia:service:ntscout`                        | `audience` option; tokens list it in `aud`             |
| OAuth client                | e.g. `ntscout-web`, linked to the resource            | the BFF that obtains tokens (scope `ntscout:access`)   |
| Service grants and policies | per organization member                               | returned by `effective-policies`, evaluated by `can()` |

Tokens carry no role and no policy: every permission decision comes from `effective-policies`.

## 2. Configuration

```ts
ntauth({
  baseUrl: process.env.NTAUTH_BASE_URL, // origin only: https://auth.neotamia.re
  audience: "urn:neotamia:service:ntscout",
  service: "ntscout",
  requiredScopes: ["ntscout:access"],
  environment: process.env.NTSCOUT_ENVIRONMENT, // "production", "staging"...
});
```

- `baseUrl` is the public NTAuth origin, the one browsers use. It must not contain `/api/auth`: the
  plugin refuses a path, because that mistake (a single option used as issuer and as URL base) made
  v1 reject every real token (audit finding 2).
- `issuer` is only needed when NTAuth's `AUTH_BASE_URL` is not `<baseUrl>/api/auth`. It must equal
  `AUTH_BASE_URL` exactly; it is never used to build a URL.
- Local development: NTAuth's public origin is the web app (`https://web.ntauth.localhost`, which
  proxies `/api/**` to the API), so `baseUrl: "https://web.ntauth.localhost"` and the default issuer
  `https://web.ntauth.localhost/api/auth` match `AUTH_BASE_URL` from `nook.toml`. Plain HTTP is only
  accepted on loopback hosts.
- Keep `policyCacheTtlMs` at its default (5 s) unless measured: it is the longest time a revoked
  permission or token stays usable on the service.
- Set `environment` on every deployment. The evaluator fails closed on a condition it cannot decide
  (spec 1.3): without the option, an `Allow` conditioned on `service.environment` never applies and a
  `Deny` conditioned on it always applies. With `NODE_ENV=production` the plugin refuses to start
  without it; elsewhere it logs a warning the first time a policy uses `service.environment`
  (NTAUTH-141).

The service validates options at startup: a wrong option throws `NTAuthConfigurationError` before the
listener opens.

## 3. Request path

1. `Authorization: Bearer <token>` is required on every route registered after the plugin.
2. The token is verified locally: ES256 signature against `<baseUrl>/api/auth/jwks` (cached, reloaded
   on an unknown `kid` at most every 30 s), `typ: at+jwt`, `iss`, `aud` membership, dates, the closed
   claim set, `service`, `organization_id`, required scopes.
3. `GET <baseUrl>/api/v1/iam/effective-policies?organization_id=<claim>&service=ntscout` with the same
   token, unless a cached answer for (subject, organization, service, token `jti`) is younger than the TTL. After the
   TTL the call carries `If-None-Match` and NTAuth answers `304` when nothing changed.
4. The handler calls `auth.authorize(action, resource)` or `auth.can(...)`.

| NTAuth answer to step 3                               | Response of the service  |
| ----------------------------------------------------- | ------------------------ |
| `200` / `304`                                         | handler runs             |
| `401` (revoked token or session)                      | `401 INVALID_TOKEN`      |
| `403` (no active grant)                               | `403 FORBIDDEN`          |
| timeout, network error, `5xx`, invalid body, redirect | `503 NTAUTH_UNAVAILABLE` |

A failure never falls back to a cached answer. Log `error.code` and, server-side only, `error.cause`
from an error hook registered before the plugin (see the README).

## 4. Revocation delays

| Event in NTAuth                      | Refused by the service after                         |
| ------------------------------------ | ---------------------------------------------------- |
| policy detached, grant revoked       | at most `policyCacheTtlMs` (5 s)                     |
| access token revoked, user suspended | at most `policyCacheTtlMs`, then `401 INVALID_TOKEN` |
| signing key rotated                  | immediately for tokens of the new key (JWKS reload)  |

`verifyAccessToken(token)` skips step 3: it cannot see revocations and suits only non-sensitive uses.

## 5. Testing a service

- Unit tests: pass `jwks` and `fetch` to the plugin, and answer `effectivePoliciesUrl` from the test.
  `packages/elysia-auth/tests/support/fake-ntauth.ts` is a complete fake issuing tokens in the real
  format (copy it; it is not published).
- Reference resource server: `tooling/e2e/resource-server/app.ts` (`GET /reports/:id` requiring
  `ntscout:access` and `ntscout:report:read` on `ntscout:report:<id>`). Run it against a local NTAuth:

  ```bash
  NTAUTH_BASE_URL=https://web.ntauth.localhost RESOURCE_SERVER_PORT=58190 \
    bun tooling/e2e/resource-server/server.ts
  ```

- NTAuth's own end-to-end check: `apps/api/tests/integration/elysia-auth.integration.test.ts`
  (SEC-02, SEC-19), run by `bun run test:integration` once the OAuth lot is merged.

## 6. Versions

`elysia` is a peer dependency pinned to NTAuth's version (decision D12): upgrade Elysia in the
service and in NTAuth together. `jose` and `@neotamia/permissions` are exact dependencies of the
published package.
