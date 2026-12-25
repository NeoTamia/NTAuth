# Lot L4: OAuth, OIDC, keys, discovery

Scope: spec 6.3 L4 on Better Auth 1.7.32 and `@better-auth/oauth-provider` 1.7.32. Files stay inside the
lot's ownership (`apps/api/src/auth/oauth/**`, `apps/api/src/routes/oauth/**`,
`packages/database/src/repositories/oauth/**`, `packages/database/src/seed-ntscout.ts`,
`packages/contracts/src/oauth.ts`, `apps/api/tests/integration/oauth/**`).

## Layout

| File                                       | Role                                                                                                                                                                                                      |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth/oauth/index.ts`                      | `createOAuthExtension()`: `jwt` (ES256, 90-day rotation, 24 h grace), the `ntauth-oauth` protocol plugin, `oauthProvider` with the SEC-21 lifetimes, prefixes, `resources`, `postLogin`, claims extension |
| `auth/oauth/config.ts`                     | lifetimes, pages, prefixes, scopes, the extra `/api/auth` whitelist                                                                                                                                       |
| `auth/oauth/better-auth-internals.ts`      | SEC-13: signed query, provider state, `request_hash`, code and refresh token lookups, client secret hash, `jwks` rows                                                                                     |
| `auth/oauth/organization.ts`               | `shouldRedirect`, `consentReferenceId`, access token claims and the issuance checks (SEC-22, SEC-24)                                                                                                      |
| `auth/oauth/protocol.ts`                   | discovery filtering and public cache, JWKS cache, strict userinfo, `jti` revocation, code-replay revocation, protocol audit                                                                               |
| `auth/oauth/verifier.ts`                   | the real `AccessTokenVerifier` (SEC-01, SEC-14)                                                                                                                                                           |
| `auth/oauth/clients.ts`, `signing-keys.ts` | `/api/v1/oauth-clients` and `/api/v1/oauth/signing-keys` services                                                                                                                                         |
| `routes/oauth/index.ts`                    | spec 5.2 endpoints, administration, root discovery routes                                                                                                                                                 |

## Decisions

1. **Binding without touching frozen files.** `runtime.ts` calls `createOAuthExtension()` without
   arguments, before the database exists in the app. The protocol plugin carries an `OAuthBinding`;
   `oauthRoutes(deps)` binds it to `db`, `clock`, `logger`, `redis` and the issuer when the app is
   composed. An unbound hook fails closed (500, or 503 on discovery).
2. **Issuance checks in the claims extension, not `customAccessTokenClaims`.** The provider's
   `extensions[].claims.accessToken` contributor receives the authenticated client, the grant type and
   the session; `customAccessTokenClaims` receives neither. It runs at every code exchange and refresh
   and refuses with `invalid_grant`: no live session, user not active, client without service, missing
   service audience or access scope, organization not a UUID, membership or grant not active. The
   SEC-13 hook journal records it as `accessTokenClaims`.
3. **Refresh needs a live session, `offline_access` included.** Better Auth lets an `offline_access`
   refresh token outlive its session. NTAuth refuses it (safest reading of 8.2 "refresh after
   sign-out"): sign-out, logout, session revocation, suspension and the 7-day session expiry end every
   token of the session. An RP has to sign the user in again after that.
4. **`requireOpenId: true`.** Every authorization is OIDC, so every access token is a JWT that goes
   through the claims checks; no opaque token can be minted without them.
5. **D10 on the server.** With exactly one eligible organization (and no conflicting
   `organization_id`), `shouldRedirect` stores the context itself and the page is skipped. The page can
   still auto-select; both are consistent.
6. **Client service in `oauth_client.reference_id`** (as the schema documents). Creation goes through
   Better Auth's admin endpoint inside `adminClientScope` (only NTAuth routes may call client and
   resource management, `clientPrivileges` refuses anything else); updates and secret rotation write
   the row directly, because Better Auth only lets the creating user change a client.
7. **Redirect URIs: https only**, absolute, normalized (`new URL(uri).href === uri`), no fragment,
   wildcard or credentials. `http://localhost` is not accepted: Better Auth refuses loopback hosts for
   `web` clients anyway.
8. **Revocation.** A valid JWT access token gets its `jti` stored in `oauth_token_revocations`
   (Better Auth answers `unsupported_token_type`). Better Auth 1.7.32 answers `400` for an unknown or
   already revoked token (its `catch` compares `error.name` with `BAD_REQUEST`); NTAuth answers `200`
   (RFC 7009 2.2), except for client authentication failures.
9. **Code replay.** Better Auth revokes the refresh tokens of a replayed code; the JWT access tokens it
   issued (code exchange and refreshes) are recorded per code in a Redis sorted set
   (`ntauth:oauth:code-tokens:<code hash>`) and revoked by `jti` on replay. Redis down: only those
   access tokens live on, at most 15 min.
10. **Signing keys.** A key change in the process bumps a generation that every verifier compares, so
    a rotated-in key is accepted at once; an unknown `kid` also triggers a reload (at most once a
    second). Emergency rotation creates the new key first, then ends the signing use of the others,
    which stay published 24 h. Better Auth's own JWKS cache (userinfo, logout) reloads on an unknown
    `kid` with a 30 s cooldown.
11. **Invalid or expired signed query on `/api/v1/oauth/*`:** `422 VALIDATION_ERROR` with the issue
    path `/oauthQuery` (the frozen catalogue has no dedicated code). Unknown or disabled client:
    `404 NOT_FOUND`. Non-eligible organization: `400 ORGANIZATION_CONTEXT_INVALID`.
12. **Non-redirectable errors** go to `<public origin>/error` (`onAPIError.errorURL`, set by the
    protocol plugin's `init`).
13. **Discovery** drops introspection, registration, DPoP, back-channel logout and `private_key_jwt`
    metadata; it advertises `none`, `client_secret_basic`, `client_secret_post` and the prompts
    `none`, `login`, `consent`. `/.well-known/openid-configuration` and
    `/.well-known/oauth-authorization-server/api/auth` are mounted at the root by `oauthRoutes`.

## Deviations from the spec

- `request_hash` follows spec 3.5 exactly (sorted query without `sig`, `exp`, `ba_iat`, `ba_pl`,
  `ba_param`, `prompt`). An RP that sends `max_age` would see it removed by Better Auth after a fresh
  sign-in and lose its context (fail closed). NTScout does not send it.
- `effective-policies` steps of SEC-01 and 8.2 (token of organization A on B, other `service`) belong
  to L3's route; the L4 tests check the verifier that route uses.
- `state` absence is refused by the RP of 6.4, not by the server (Better Auth accepts it).
- The end-session confirmation page of Better Auth (`/oauth2/end-session/confirm`) is not whitelisted:
  a logout whose hint does not match the browser session shows Better Auth's confirmation page, which
  cannot be confirmed; no session is ended (safe).

## Until L2 and L3 land

`getActiveMembership`, `listEligibleOrganizations` and `hasActiveServiceGrant` are consumed through
`MembershipDirectory` (default: the frozen repositories). The tests replace them with the socle's
`createMembershipDirectoryDouble` through `oauthBindingOf(auth).useDirectory(...)`; real rows
(organizations, memberships) still back the foreign keys. After the merge, the integration tests can
drop the double.

## Requests to the integrator

1. `runtime.ts`: pass `createNTAuthAccessTokenVerifier({ db, issuer: env.authBaseUrl, clock })`
   (exported by `auth/oauth`) as `accessTokenVerifier`, or reuse `oauthBindingOf(auth).runtime.verifier`
   once the routes are built.
2. `cli/bootstrap-admin.ts`: build `createAuth({ ..., extension: createOAuthExtension() })` and call
   `ensureSigningKey(auth, { db, clock: systemClock })` (`auth/oauth/signing-keys.ts`) so the first
   key exists before traffic (SEC-35).
3. Root `package.json`: `"db:seed:ntscout": "bun --env-file=.env packages/database/src/seed-ntscout.ts"`
   (P1). The seed needs a platform administrator (run `db:bootstrap-admin` first).
4. `docs/operations/`: the `BETTER_AUTH_SECRETS` rotation procedure of SEC-15, as tested in
   `secret-rotation.integration.test.ts` (`2:B,1:A`, then emergency key rotation, then drop `1:` after
   24 h).
5. Rate limits of `authorize` and `token` (SEC-09) are L1's rules; nothing in L4 keys on `client_id`.

## Tests (`apps/api/tests/integration/oauth/`)

| File                 | Covers                                                                                              |
| -------------------- | --------------------------------------------------------------------------------------------------- |
| `flow`               | P7 end to end, D9, D10, SEC-06, SEC-22, SEC-24, userinfo, revocation, logout, audit, SEC-27, SEC-31 |
| `protocol`           | 8.2 negatives, SEC-21 (lifetimes, PKCE, exact redirect URI, scopes, resources, hashed storage)      |
| `discovery`          | 8.2 discovery, JWKS, SEC-17 generated whitelist, SEC-35 caching                                     |
| `issuer`             | SEC-01 on a real listener with a foreign `Host` and scheme, static check                            |
| `internals-contract` | SEC-13 formats, hook journal, request hash, static check                                            |
| `verifier`           | SEC-14 one query, forged tokens, revocation; SEC-19 claim set                                       |
| `admin`              | SEC-26 guards, SEC-34 clients, P1 seed shape, SEC-35 and P9 keys                                    |
| `secret-rotation`    | SEC-15 Better Auth secrets                                                                          |
