# @neotamia/elysia-auth

Elysia 2 plugin for NeoTamia resource servers (NTScout first). It verifies NTAuth access tokens,
loads the caller's effective IAM policies from NTAuth and evaluates them locally with
`@neotamia/permissions`. Errors are RFC 9457 problem documents with an RFC 6750 `WWW-Authenticate`
challenge.

License: GPL-3.0-only.

## Install

```bash
bun add @neotamia/elysia-auth elysia@2.0.0-rc.11
```

`elysia` is a peer dependency pinned to the version NTAuth is built and tested with (decision D12):
the service must use the same Elysia version, or the plugin's types will not match its app.

## Usage

```ts
import { Elysia } from "elysia";
import { ntauth } from "@neotamia/elysia-auth";

const app = new Elysia()
  // Public routes go before the plugin: every route after it requires a token.
  .get("/health", () => "ok")
  .use(
    ntauth({
      baseUrl: "https://auth.neotamia.re", // NTAuth origin, without a path
      audience: "urn:neotamia:service:ntscout",
      service: "ntscout",
      requiredScopes: ["ntscout:access"],
      environment: "production", // value of the `service.environment` condition variable
    })
  )
  .get("/reports/:id", ({ auth, params }) => {
    // Throws NTAuthError("FORBIDDEN"), answered as a 403 problem, unless a policy allows it.
    auth.authorize("ntscout:report:read", `ntscout:report:${params.id}`);
    return loadReport(auth.organizationId, params.id);
  })
  .get("/reports", ({ auth }) => {
    // can() never throws: use it to filter or to adapt a response.
    const canExport = auth.can("ntscout:report:export", "ntscout:report:all").allowed;
    return listReports(auth.organizationId, { canExport });
  })
  .listen(3000);
```

`auth` is an `NTAuthRequestContext`:

| Member                        | Content                                                                                                                                                                                              |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `claims`                      | verified claims: `iss`, `sub`, `aud`, `azp`, `client_id`, `exp`, `iat`, `jti`, `sid` (absent after an `offline_access` refresh once the NTAuth session ended), `organization_id`, `service`, `scope` |
| `subject`, `organizationId`   | `sub` and `organization_id`                                                                                                                                                                          |
| `scopes`                      | granted scopes                                                                                                                                                                                       |
| `policies`                    | `{ etag, statements }`: effective statements for (subject, organization, service)                                                                                                                    |
| `conditionContext`            | variables used by policy conditions (`user.*`, `organization.*`, `service.*`)                                                                                                                        |
| `can(action, resource)`       | deny-first `PolicyDecision` (`allowed`, `reason`, matched statement IDs)                                                                                                                             |
| `authorize(action, resource)` | throws `NTAuthError("FORBIDDEN")` unless allowed                                                                                                                                                     |

Authentication runs in the transform phase, before validation: an anonymous caller gets a `401`,
never a validation error that would describe the route's schema.

## Options

| Option                  | Default                                    | Notes                                                              |
| ----------------------- | ------------------------------------------ | ------------------------------------------------------------------ |
| `baseUrl`               | required                                   | NTAuth origin (`https://...`, no path). Only used to build URLs.   |
| `issuer`                | `${baseUrl}/api/auth`                      | Exact expected `iss`. Never used to build a URL.                   |
| `jwksUri`               | `${baseUrl}/api/auth/jwks`                 |                                                                    |
| `effectivePoliciesUrl`  | `${baseUrl}/api/v1/iam/effective-policies` |                                                                    |
| `audience`              | required                                   | Must be one of the token's `aud` values (a list in NTAuth tokens). |
| `service`               | required                                   | IAM service key; must equal the `service` claim.                   |
| `environment`           | none; required in production               | `service.environment` condition variable. See below.               |
| `requiredScopes`        | `[]`                                       | Set `["ntscout:access"]` for NTScout.                              |
| `policyCacheTtlMs`      | `5000`                                     | 0 to 30 000. Bounds how long a revoked permission stays usable.    |
| `clockToleranceSeconds` | `5`                                        | 0 to 60, for `exp`, `nbf` and `iat`.                               |
| `timeoutMs`             | `2000`                                     | Each call to NTAuth (JWKS, effective policies).                    |
| `jwks`, `fetch`         | none                                       | Tests: static key set and injected fetch.                          |

### `environment`

`environment` is the value policies see as `service.environment` (`"production"`, `"staging"`...).
NTAuth evaluates conditions fail-closed: when the option is absent, every condition on
`service.environment` is undecidable, so a `Deny` conditioned on it **always** applies and an `Allow`
conditioned on it never does. A service without the option would refuse those accesses silently.

- When `NODE_ENV` is `production`, the plugin refuses to start without `environment`
  (`NTAuthConfigurationError`). It cannot check the service's policies first: they are per user and
  only reach it with a request's token.
- Elsewhere the option stays optional, and the first time effective policies use
  `service.environment` without it the verifier logs one `console.warn` naming the statements
  (`sid`, or `#<position>` without one).

Set it from the deployment, e.g. `environment: process.env.NTSCOUT_ENVIRONMENT`, even if no policy
uses it yet.

Every NTAuth URL must use HTTPS (HTTP is accepted on loopback hosts only), since the
effective-policies call forwards the caller's bearer token. Invalid options throw
`NTAuthConfigurationError` when the plugin is created, before the service listens.

## What is checked

- Token: `ES256` only, header `typ: at+jwt`, signature against the NTAuth JWKS (cached by `jose`,
  reloaded on an unknown `kid` at most every 30 s), `iss` equal to `issuer`, `audience` among `aud`,
  `exp`, `iat` and `nbf` with the clock tolerance, every claim of the NTAuth contract present and
  typed, no other claim, `service` equal to the option, `organization_id` a UUID, required scopes.
- Effective policies: `GET {effectivePoliciesUrl}?organization_id=<claim>&service=<service>` with the
  same bearer token, cached per (subject, organization, service, token `jti`) for `policyCacheTtlMs` in an LRU of
  10 000 entries; after the TTL the call sends `If-None-Match` and a `304` renews the entry. The answer
  must be about the token's subject, organization and service, and every statement must be valid for
  the service.

## Errors

| Status | `code`                    | When                                                         | `WWW-Authenticate`                               |
| ------ | ------------------------- | ------------------------------------------------------------ | ------------------------------------------------ |
| 401    | `AUTHENTICATION_REQUIRED` | no `Authorization: Bearer` header                            | `Bearer`                                         |
| 401    | `INVALID_TOKEN`           | malformed, invalid, expired or revoked token (NTAuth `401`)  | `Bearer error="invalid_token"`                   |
| 403    | `INSUFFICIENT_SCOPE`      | a required scope is missing                                  | `Bearer error="insufficient_scope", scope="..."` |
| 403    | `FORBIDDEN`               | no active grant (NTAuth `403`) or `authorize()` refused      | none                                             |
| 503    | `NTAUTH_UNAVAILABLE`      | NTAuth unreachable, slow, `5xx` or answering an invalid body | none                                             |

Access is never granted on error: a stale cache entry is not served when NTAuth fails. Bodies are
`{ type, code, title, status }` with `content-type: application/problem+json` and
`cache-control: no-store`; they never say why a token was refused. The reason is kept in the error's
`cause` for server-side logs.

The plugin answers its own errors. To add the service's request id, or to log the cause, handle
`NTAuthError` in an error hook registered before the plugin:

```ts
import { NTAuthError } from "@neotamia/elysia-auth";

app.onError(({ error, request }) => {
  if (error instanceof NTAuthError) {
    logger.warn("auth.refused", { errorCode: error.code });
    return error.toResponse({ requestId: requestIdOf(request) });
  }
});
```

## Without Elysia

`createNTAuthVerifier(options)` returns `authenticate(request)`, `verifyAccessToken(token)` (local
checks only, no call to NTAuth) and `invalidate()`. The plugin is a thin layer over it.

## Tests in a service

Pass `jwks` (a static key set) and `fetch` (a function answering `effectivePoliciesUrl`) to test
routes without a running NTAuth. See `tests/support/fake-ntauth.ts` in the NTAuth repository for a
fake server that issues tokens in the real NTAuth format.
