# L5: `@neotamia/elysia-auth`

Lot notes: what was delivered, decisions taken where the spec (2.7, 6.3 L5, 3.4, SEC-02, SEC-14,
SEC-19) left room, and what the integration phase still has to do.

## Delivered

| Item                                                                             | Where                                                        |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `createNTAuthVerifier`, `ntauth()`, `NTAuthError`                                | `packages/elysia-auth/src`                                   |
| Fake NTAuth issuing tokens in the Better Auth 1.7.32 format                      | `packages/elysia-auth/tests/support/fake-ntauth.ts`          |
| Unit tests: every refusal, `503` on timeout, bounded LRU, SEC-02, SEC-14, SEC-19 | `packages/elysia-auth/tests/unit`                            |
| Contract parity (types and runtime, without importing contracts from `src`)      | `tests/unit/contracts-parity.test.ts`                        |
| Publication manifest and tarball (`bun run release:pack`)                        | `tooling/release` (shared)                                   |
| Test resource server (`GET /reports/:id`)                                        | `tooling/e2e/resource-server`                                |
| API integration test (SEC-02, SEC-19 against the real flow)                      | `apps/api/tests/integration/elysia-auth.integration.test.ts` |
| Integration guide                                                                | `docs/integrations/elysia-auth.md`                           |

## Decisions (safest option where the spec was open)

1. **Closed claim set.** A token with a claim outside `AccessTokenClaimsSchema` is refused, including
   `policies_etag` (SEC-19: never required, and no longer meaningful). `nbf` is the only extra claim
   tolerated, because 2.7 asks for it to be checked with the tolerance.
2. **Open effective-policies answer.** Unknown members of the answer are ignored, so that an additive
   contract change in NTAuth does not break deployed services. Every member the plugin uses is
   checked strictly: `etag` format, `subjectUserId`, `organizationId` and `service` equal to the token,
   `conditionContext` matching the same identities, each statement valid for the service.
3. **Statements validated one by one.** The effective list merges several policies, so the
   100-statement limit of a document does not apply to it; each statement is validated as a document
   of one statement. The list is capped at 5 000 statements and the body at 1 MiB (`503` beyond).
4. **JWKS failures are an outage.** NTAuth unreachable, slow or answering a non-JWKS on the key set
   gives `503 NTAUTH_UNAVAILABLE`; only a `kid` still unknown after a reload gives `401`.
5. **RFC 6750 challenges.** No credentials (or another scheme): `401 AUTHENTICATION_REQUIRED` with a
   bare `Bearer` challenge, as RFC 6750 3.1 requires. `INSUFFICIENT_SCOPE` names the required scopes.
   `FORBIDDEN` (a policy or grant decision) and `NTAUTH_UNAVAILABLE` carry no challenge, since
   neither is about the token.
6. **HTTPS only.** The effective-policies call forwards the caller's bearer token, so every NTAuth URL
   must be HTTPS, except on loopback hosts. Redirects are never followed (JWKS or policies).
7. **F2 guard.** `baseUrl` with a path is refused at construction instead of silently building
   `/api/auth/api/auth/jwks`.
8. **Bounded options.** `policyCacheTtlMs` 0 to 30 000 (spec maximum), `clockToleranceSeconds` 0 to
   60, `timeoutMs` 1 to 30 000; invalid options throw `NTAuthConfigurationError` at startup.
9. **Weak ETag header accepted.** A compressing reverse proxy turns `"x"` into `W/"x"`; the body keeps
   the strong value, which is what `If-None-Match` sends.
10. **Authentication before validation.** Elysia 2 runs `derive` after schema validation, so the
    plugin authenticates in the transform phase and `derive` only exposes the typed result. An
    anonymous caller gets `401`, never a `422` describing the route.
11. **No plugin `name`.** Elysia deduplicates named plugins; two `ntauth()` for two services in one
    app would otherwise silently share the first configuration.
12. **`requiredScopes` defaults to `[]`** as in 2.7 (the plugin is not NTScout-specific). The README,
    the integration guide and the test resource server use `["ntscout:access"]`.
13. **No `requestId` in the plugin's problems.** Request IDs belong to the resource server; it adds
    them with `error.toResponse({ requestId })` from its own error hook (tested). The refusal reason is
    only in `error.cause`.
14. **Cached answers are frozen**, so a handler cannot alter what the next request of the same
    subject sees. A stale entry is never served when NTAuth fails after the TTL.

## Publication

`bun run release:pack` (in `packages/elysia-auth` or `packages/permissions`, script shared in
`tooling/release/pack.ts` since NTAUTH-131) builds `dist`, stages `.release/package` with `dist`,
`README.md`, `LICENSE` and a manifest whose dependencies are exact versions (`catalog:` and
`workspace:*` resolved), then packs one tarball. Without `--dry-run` it refuses the `0.0.0`
placeholder, for the package and for `@neotamia/permissions`. License: `GPL-3.0-only`, confirmed by
the owner; the GPL text ships as `LICENSE` in both packages. Publication: `.github/workflows/npm-release.yaml`
and `tooling/release/publish.ts`, described in `docs/operations/releases.md`.

## Integration phase (6.4)

- **SEC-02 / SEC-19 end to end.** The real-flow suite of `elysia-auth.integration.test.ts` is skipped
  while `createOAuthExtension()` registers no plugin. Once L4 is merged it runs and fails until
  `issueRealNtscoutAccess` is wired to L4's PKCE flow helper (seed NTScout client and resource,
  membership, grant, a policy allowing `ntscout:report:read`, then the flow) and to an IAM call that
  removes the policy (L3). The assertions are already written.
- **Release workflow.** Done (NTAUTH-131): `.github/workflows/npm-release.yaml` publishes the tarball
  of `bun run release:pack` to npm and GitHub Packages and compares integrities (NTAUTH-101).
- **`@neotamia/permissions` is published first**, with its own release manifest (dist exports);
  this lot pins it to an exact version.
- **E2E.** To use the resource server in Playwright, add a web server running
  `bun tooling/e2e/resource-server/server.ts` with `NTAUTH_BASE_URL` set to the web origin.
- **Workspace note.** `tooling/` is not a workspace, so the resource server and the API test import
  the package from its sources by relative path. Declaring `@neotamia/elysia-auth` in `apps/api`
  devDependencies (integrator, lockfile) would allow a normal import.
