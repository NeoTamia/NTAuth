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
| `auth/oauth/redirect-uris.ts`              | redirect URI policy of SEC-34: https, http on loopback hosts only                                                                                                                                         |
| `auth/oauth/clients.ts`, `signing-keys.ts` | `/api/v1/oauth-clients` and `/api/v1/oauth/signing-keys` services                                                                                                                                         |
| `auth/oauth/consents.ts`                   | the user's own consents: listing and revocation (decision 16)                                                                                                                                             |
| `routes/oauth/index.ts`                    | spec 5.2 endpoints, administration, root discovery routes                                                                                                                                                 |

## Decisions

1. **Binding without touching frozen files.** `runtime.ts` calls `createOAuthExtension()` without
   arguments, before the database exists in the app. The protocol plugin carries an `OAuthBinding`;
   `oauthRoutes(deps)` binds it to `db`, `clock`, `logger`, `redis` and the issuer when the app is
   composed. An unbound hook fails closed (500, or 503 on discovery).
2. **Issuance checks in the claims extension, not `customAccessTokenClaims`.** The provider's
   `extensions[].claims.accessToken` contributor receives the authenticated client, the grant type and
   the session; `customAccessTokenClaims` receives neither. It runs at every code exchange and refresh
   and refuses with `invalid_grant`: no live session without `offline_access`, user not active, client without service, missing
   service audience or access scope, organization not a UUID, membership or grant not active. The
   SEC-13 hook journal records it as `accessTokenClaims`.
3. **Refresh tokens follow standard OIDC (owner decision, 2026-12-25; replaces "refresh needs a live
   session").**
   - **Without `offline_access`**, Better Auth issues no refresh token at the code exchange (spec 3.4:
     `offline_access` is the refresh family). The access token lives with the NTAuth session:
     sign-out, RP-initiated logout, session revocation and session expiry end it. A refresh that
     narrows `scope` below `offline_access` gets one last refresh token, bound to the session in the
     same way (Better Auth, OIDC Back-Channel Logout 2.7).
   - **With `offline_access`**, the family outlives the session: sign-out, RP-initiated logout,
     session revocation and the 7-day session expiry leave it alone.
   - **Lifetime**: 30 days per refresh token (spec 1.3 and SEC-21, `refreshTokenExpiresIn: 2592000`),
     counted again from each rotation (Better Auth gives each new token `now + 30 d`). An idle family
     dies after 30 days; a family used at least once every 30 days has no absolute cap.
   - **Rotation and replay** are unchanged: every use rotates, `refreshTokenReuseInterval: 0`, a
     replayed token deletes the whole family of the (client, user) pair and is audited
     `oauth.refresh.replay_detected`.
   - **What ends an offline family**: a replay; RFC 7009 revocation of the refresh token by the RP;
     suspension, deactivation or deletion of the account (`revokeUserAuthState`); a platform
     administrator's `POST /api/v1/users/:userId/sessions/revoke`; a password change (the families
     issued in the current session included, only its session-bound tokens stay) or reset; a
     suspended or removed membership and a suspended organization (`revokeOrganizationTokens`); a
     disabled client; the user's revocation of the consent (decision 16). The issuance checks of decision 2 still run at every refresh, so a revoked
     service grant, a lost membership or an inactive user also refuse the next refresh
     (`invalid_grant`) whether or not a row was revoked.
   - **Access tokens**: `sid` names the session while it lives and is absent from a token refreshed
     after it ended (`sid` optional in `AccessTokenClaimsSchema` and `@neotamia/elysia-auth`). The
     verifier (SEC-14) accepts a token while its session lives, or, when it carries `offline_access`,
     while a live unexpired refresh token of the same user, client and organization exists, still in
     one SQL query: an offline access token survives sign-out and dies with its family at once.
     `oauth_token_revocations.session_id` is nullable (migration
     `20261225104631_offline_revocations`) for the `jti` of a token without `sid`.
   - **User-facing revocation**: since NTAUTH-138 the user lists and revokes their consents
     (decision 16), without contacting an administrator. Better Auth's own consent endpoints stay
     outside the whitelist.
4. **`requireOpenId: true`.** Every authorization is OIDC, so every access token is a JWT that goes
   through the claims checks; no opaque token can be minted without them.
5. **D10 on the server.** With exactly one eligible organization (and no conflicting
   `organization_id`), `shouldRedirect` stores the context itself and the page is skipped. The page can
   still auto-select; both are consistent.
6. **Client service in `oauth_client.reference_id`** (as the schema documents). Creation goes through
   Better Auth's admin endpoint inside `adminClientScope` (only NTAuth routes may call client and
   resource management, `clientPrivileges` refuses anything else); updates and secret rotation write
   the row directly, because Better Auth only lets the creating user change a client.
7. **Redirect URIs: https, or http on loopback only** (owner decision, 2026-12-25; SEC-34, RFC 8252):
   plain `http` only on the exact hosts `localhost`, `127.0.0.1` and `[::1]`, on any port, in every
   environment. Absolute, normalized (`new URL(uri).href === uri`), no fragment, wildcard or
   credentials, no other scheme; `http://localhost.evil.com`, `http://127.0.0.1.nip.io` or
   `http://localhost@evil.com` are refused (`auth/oauth/redirect-uris.ts`, the same rule for
   post-logout URIs). Better Auth refuses loopback `http` for `web` clients unless
   `allowInsecureRedirectUri` accepts it: NTAuth passes the same `isLoopbackHttpUrl`. The authorization
   still compares the URI byte for byte (web clients get no loopback port relaxation).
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
    second); loaded keys are read again after 60 s, so another instance sees a withdrawal. A manual
    rotation creates the new key first. `scheduled` then ends the signing use of the others, which
    stay published 24 h; `emergency` withdraws them at once (signing end moved back by the grace, so
    they leave the JWKS and the verifier refuses their tokens, V2-03). Better Auth's own JWKS cache
    (logout `id_token_hint`) reloads on an unknown `kid` with a 30 s cooldown; userinfo goes through
    the NTAuth verifier first.
11. **Invalid or expired signed query on `/api/v1/oauth/*`:** `422 VALIDATION_ERROR` with the issue
    path `/oauthQuery` (the frozen catalogue has no dedicated code). Unknown or disabled client:
    `404 NOT_FOUND`. Non-eligible organization: `400 ORGANIZATION_CONTEXT_INVALID`.
12. **Non-redirectable errors** go to `<public origin>/error` (`onAPIError.errorURL`, set by the
    protocol plugin's `init`).
13. **Discovery** drops introspection, registration, DPoP, back-channel logout and `private_key_jwt`
    metadata; it advertises `none`, `client_secret_basic`, `client_secret_post` and the prompts
    `none`, `login`, `consent`. `/.well-known/openid-configuration` and
    `/.well-known/oauth-authorization-server/api/auth` are mounted at the root by `oauthRoutes`.
14. **Refresh rotation against revocations (V2-04).** Better Auth rotates a refresh token in two
    autocommitted statements (revoke the presented row, insert the successor); a revocation is one
    UPDATE and could fall between them. Every revocation of a user's refresh tokens
    (`revokeUserAuthState`, password change and reset, a member's suspension or removal) first bumps
    `user.auth_generation`, which holds the user row lock until it commits. The token before-hook
    reads the generation; the after-hook reads it again with `FOR SHARE`, so it waits for a revocation
    in flight. A change revokes the successor and the access token minted with it, audits
    `oauth.token.denied` and answers `400 invalid_grant`. Since NTAUTH-138 a code exchange compares
    the generation of the code's user the same way, so a revocation that overlaps it (a consent
    revocation in particular) also drops what it minted. A revocation that locks the row after that
    read starts its UPDATE after the successor was committed and revokes it itself. An organization
    suspension (all members) relies on the status checks of the next refresh and of the claims.
15. **Disabling a client (V2-12).** The disabling updates the client row first, then revokes every
    refresh token and stored access token of the client in the same transaction (audited
    `revokedRefreshTokens`); re-enabling it revives no family. The verifier refuses any token of a
    disabled client. The token after-hook reads `oauth_client.disabled` with `FOR SHARE` and drops
    what it minted if a disabling committed meanwhile (`400 invalid_client`). Each disabling also sets
    `oauth_client.tokens_valid_after` (NTAUTH-140): once the client is enabled again, the verifier
    still refuses every access token whose `iat` is earlier (a token of the very second of the
    disabling included, `iat` having whole seconds), like the `jti` revocation of RFC 7009 and the
    user-level `auth_generation` of V2-04. A resource server learns it at its next
    `effective-policies` call: at most `policyCacheTtlMs` later (5 s by default, 30 s at most).

16. **The user's own consents (NTAUTH-138).** Two Session routes, declared in `routes/oauth`:
    - `GET /api/v1/me/oauth-consents` (`OAuthConsentPageSchema`, `nextCursor` always null, at most
      500 entries): one entry per `oauth_consent` row of the user, that is per (client,
      organization) (D9), with the public client card, the organization, the consented scopes, the
      consent date and `lastUsedAt`. The last use is the newest `oauth.token.issued` or
      `oauth.token.refreshed` success of the triplet since the consent, read from `audit_events`
      through the actor index: no new column. It depends on the audit write (best effort on the
      protocol endpoints) and on its retention (365 days); `null` means "not used since the
      consent".
    - `DELETE /api/v1/me/oauth-consents/:consentId` (`204`): in one transaction, bumps
      `user.auth_generation` first (decision 14), deletes the consent (`id` and `user_id` together,
      so another user's consent or an unknown one is `404 NOT_FOUND`, the same answer, and nothing
      changes), deletes every refresh token row of the (user, client, organization), revokes its
      stored access tokens, writes a `jti` revocation for every live JWT access token of the triplet
      and audits `oauth.consent.revoked` (actor the user, `resourceId` the client, organization,
      service, `revokedRefreshFamilies`, `revokedAccessTokens`).
    - **Refresh rows deleted, not marked revoked**: Better Auth treats a revoked refresh token
      presented again as a replay and deletes every family of the (client, user) pair. Marking them
      revoked would let the RP's next refresh end the consents of the user's other organizations;
      an unknown token is a plain `invalid_grant` (`oauth.token.denied`, no
      `oauth.refresh.replay_detected`).
    - **JWT access tokens**: they are not stored, so the token after-hook indexes every minted
      access token in Redis per triplet (`ntauth:oauth:grant-tokens:<user>:<client>:<organization>`,
      sorted by `exp`, expired entries pruned at each insertion, key TTL 16 min). The entry is written
      before the generation check, so a revocation that does not make the request fail finds it. A
      session-bound token and an offline token whose session still lives would otherwise survive
      their 15 minutes: the verifier accepts them through `sid`.
    - **Issuance check**: the claims extension (decision 2) refuses with `invalid_grant` a code
      exchange or a refresh when the client asks for consent (`skip_consent` not true) and the
      user has no consent for the organization. A code issued before the revocation is therefore
      never exchanged after it, and a re-authorization shows the consent page again.
    - **Races** (`consent-race.integration.test.ts`): revocation between Better Auth's two rotation
      statements, revocation still uncommitted when the rotation ends, code exchange overlapping an
      uncommitted revocation: every case answers `400 invalid_grant` and leaves no live family.
    - **Guards**: `requireSession`, CSRF of `/api/v1` (Origin and JSON, DELETE without body),
      `oauth_consents_ip` (120 / 60 s per IP on both routes), refusals `401` and `404` not audited
      (SEC-27 audits `403` only). No error schema is declared (`docs/v2/app-type.md`): the web reads
      `404` through `toApiError`. `apps/api/dist/app.d.ts`: 289 781 o before, 292 675 o after.
    - **Limits**: a client with `skip_consent` gets no consent row from Better Auth, so it is neither
      listed nor revocable by the user (none today: NTScout asks for consent, D9). With Redis
      unavailable, the revocation still deletes the consent and the families, but the JWT access
      tokens it could not read live on until they expire (15 min at most), like the code replay of
      decision 9; tokens issued before this index existed are in the same case.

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

- Owner decisions of 2026-12-25 (decisions 3 and 7) go beyond the letter of the spec: P7 step 11 and
  SEC-24 read "the logout revokes the tokens of the session", which now holds only for the
  session-bound ones; `AccessTokenClaimsSchema` (3.4) had a required `sid`; the schema of 3.5 had
  `oauth_token_revocations.session_id not null`; SEC-34 allowed `http://localhost` in development
  only, it is now the three loopback hosts in every environment (RFC 8252).

## Since the merge

The membership and grant checks call `getActiveMembership`, `listEligibleOrganizations` and
`hasActiveServiceGrant` directly; the `MembershipDirectory` seam and its test double are gone and the
integration tests write real memberships and grants (`docs/v2/integration.md`).

## Requests to the integrator (all done, see docs/v2/integration.md)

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

| File                 | Covers                                                                                                                                                                                                                                         |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `flow`               | P7 end to end, D9, D10, SEC-06, SEC-22, SEC-24, userinfo, revocation, logout, audit, SEC-27, SEC-31; `offline_access` after sign-out, session revocation and expiry, without `offline_access`, narrowed refresh, the events that end a family  |
| `protocol`           | 8.2 negatives, SEC-21 (lifetimes, PKCE, exact redirect URI, scopes, resources, hashed storage)                                                                                                                                                 |
| `discovery`          | 8.2 discovery, JWKS, SEC-17 generated whitelist, SEC-35 caching                                                                                                                                                                                |
| `issuer`             | SEC-01 on a real listener with a foreign `Host` and scheme, static check                                                                                                                                                                       |
| `internals-contract` | SEC-13 formats, hook journal, request hash, static check                                                                                                                                                                                       |
| `verifier`           | SEC-14 one query, forged tokens, revocation, token without `sid`; SEC-19 claim set                                                                                                                                                             |
| `admin`              | SEC-26 guards, SEC-34 clients (loopback `http` client end to end), P1 seed shape, SEC-35 and P9 keys                                                                                                                                           |
| `secret-rotation`    | SEC-15 Better Auth secrets                                                                                                                                                                                                                     |
| `consents`           | NTAUTH-138: listing, isolation between users (`404`), revocation of the triplet (refresh, userinfo, `effective-policies`), other organization untouched, `offline_access` after sign-out, session-bound token, code issued before, CSRF, limit |
| `consent-race`       | NTAUTH-138 with V2-04: revocation between the rotation statements, revocation in flight, code exchange in flight                                                                                                                               |

Unit: `apps/api/tests/unit/redirect-uris.test.ts` (SEC-34 accepted and refused URIs). E2E:
`apps/web/tests/e2e/p7.e2e.ts`, NTScout after an NTAuth sign-out with and without `offline_access`;
`apps/web/tests/e2e/consents.e2e.ts`, NTScout loses its `offline_access` family and its access
token once the user revokes the consent from `/account/applications`.
