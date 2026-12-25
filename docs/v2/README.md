# NTAuth v2 : guide des lots

Ce document explique comment travailler sur la réécriture NTAuth v2 après le socle (tag `v2-socle`).
La source de vérité fonctionnelle reste la spécification `ntauth-v2-spec.md` (décisions D1 à D12
figées) et le rapport de spike [`spike-s0.md`](./spike-s0.md). Les règles du dépôt
([AGENTS.md](../../AGENTS.md), [CODING_STANDARDS.md](../../CODING_STANDARDS.md),
[CONTRIBUTING.md](../../CONTRIBUTING.md)) s'appliquent sans exception.

## 1. Démarrer

Prérequis : Bun 1.5.0, Docker, Nook (facultatif) et le Mailpit partagé.

```bash
bun install --frozen-lockfile
bun run env:init                      # crée .env avec des secrets de développement générés
docker compose -f ~/Dev/Personal/mailpit/compose.yaml up -d   # Mailpit partagé, une seule fois
docker compose up -d postgres redis   # PostgreSQL 18 et Redis sur 127.0.0.1
bun run db:migrate
bun run dev                           # API, worker et web via Nook
```

| Service                        | Adresse locale                                  | Notes                                                  |
| ------------------------------ | ----------------------------------------------- | ------------------------------------------------------ |
| Web (origine publique, issuer) | `https://web.ntauth.localhost`                  | Nitro relaie `/api/**` et `/.well-known/**` vers l'API |
| API                            | `https://api.ntauth.localhost`                  | `AUTH_BASE_URL=https://web.ntauth.localhost/api/auth`  |
| Worker                         | `https://worker.ntauth.localhost`               | `/health`, `/ready`, `/metrics`                        |
| PostgreSQL                     | `127.0.0.1:55632` (`POSTGRES_HOST_PORT`)        | bases `ntauth` et `ntauth_test`                        |
| Redis                          | `127.0.0.1:56479` (`REDIS_HOST_PORT`)           | base 1 pour les tests                                  |
| Mailpit                        | `https://mail.localhost`, SMTP `127.0.0.1:1025` | jamais de service mail dans `compose.yaml`             |

Sans Nook : `API_PORT=58080`, `WORKER_PORT=58081`, Nuxt sur `WEB_HOST_PORT`. Le volume Compose
s'appelle `postgres18-data` : le volume `postgres-data` du projet Compose `ntauth` contient la base
v1, que la v2 ne réutilise jamais (D6).

Commandes de vérification (avant chaque commit) :

```bash
bun run check              # format, lint, doublons du catalogue, types, tests unitaires, builds
bun run test:integration   # PostgreSQL et Redis réels (TEST_DATABASE_URL, TEST_REDIS_URL)
bun run test:e2e           # Playwright desktop et mobile, ports 58100 (web) et 58180 (API)
bun run test:sec           # uniquement les tests nommés SEC-nn
```

`bun run db:generate` doit répondre « No schema changes » (job CI `schema-drift`, SEC-10).

## 2. Branches et commits

- Une branche par lot depuis `rewrite/v2` au tag `v2-socle` (`feature/v2-l1-identity`...), PR vers
  `rewrite/v2`, rebase quotidien.
- Conventional Commits avec le scope du lot : `feat(identity): ...`, `feat(organizations): ...`,
  `feat(iam): ...`, `feat(oauth): ...`, `feat(elysia-auth): ...`, `feat(web): ...`.
- Aucun lot n'ajoute de dépendance : toutes les versions sont dans le catalogue racine. Besoin d'un
  paquet : demande à l'intégrateur, qui met à jour `package.json`, `bun.lock` et lance
  `bun run deps:check`.
- Chaque lot livre `docs/v2/<lot>.md` (décisions, écarts) et ses tests `SEC-*`.
- Définition de terminé : `bun run check` vert, tests d'intégration du lot verts sur PostgreSQL et
  Redis réels, `SEC-*` du lot verts, aucun fichier hors de sa propriété modifié.

## 3. Propriété des fichiers

### Gelés (intégrateur seulement)

`package.json` racine, `bun.lock`, `turbo.json`, `docker/**`, `compose*.yaml`, `.github/**`,
`apps/api/src/app.ts`, `apps/api/src/env.ts`, `apps/api/src/runtime.ts`, `apps/api/src/index.ts`,
`apps/api/src/http/**`, `apps/api/src/auth/better-auth.ts`, `apps/api/src/auth/paths.ts`,
`apps/api/src/auth/access-token.ts`, `apps/api/src/routes/registry.ts`,
`apps/api/src/routes/dependencies.ts`, `apps/api/src/security/rate-limit/{types,store,limiter}.ts`,
`packages/database/src/schema/**`, `packages/database/migrations/**`,
`packages/database/src/{client,migrations,transaction,keyring,keyring-check,outbox,audit,errors}.ts`,
`packages/contracts/src/{common,enums,problems}.ts`, `apps/web/nuxt.config.ts` (sauf `routeRules`,
modifiables par L6 avec revue).

### Par lot

| Lot                                                | Fichiers                                                                                                                                                                                                                                                                                                        |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| L1 identité, MFA, rate limiting                    | `apps/api/src/routes/identity/**`, `apps/api/src/security/rate-limit/rules.ts`, `packages/database/src/repositories/identity/**`, `packages/database/src/bootstrap-admin.ts`, `packages/database/src/reset-mfa-cli.ts`, `packages/database/src/audit-actions/identity.ts`, `packages/contracts/src/identity.ts` |
| L2 organisations, invitations, utilisateurs, audit | `apps/api/src/routes/{organizations,users,audit}/**`, `packages/database/src/repositories/{organizations,users}/**`, `packages/database/src/repositories/audit-read.ts`, `packages/database/src/audit-actions/organizations.ts`, `packages/contracts/src/{organizations,users,audit}.ts`                        |
| L3 IAM et policies                                 | `apps/api/src/routes/iam/**`, `apps/api/src/iam/**`, `packages/database/src/repositories/iam/**`, `packages/database/src/audit-actions/iam.ts`, `packages/contracts/src/iam.ts`, `packages/permissions/**`                                                                                                      |
| L4 OAuth, OIDC, clés                               | `apps/api/src/auth/oauth/**`, `apps/api/src/routes/oauth/**`, `packages/database/src/repositories/oauth/**`, `packages/database/src/seed-ntscout.ts`, `packages/database/src/audit-actions/oauth.ts`, `packages/contracts/src/oauth.ts`, `apps/api/tests/integration/oauth/**`                                  |
| L5 `@neotamia/elysia-auth`                         | `packages/elysia-auth/**`, `apps/api/tests/integration/elysia-auth.integration.test.ts`, `tooling/e2e/resource-server/**`, `docs/integrations/elysia-auth.md`                                                                                                                                                   |
| L6 frontend                                        | `apps/web/**` hors fichiers gelés, `apps/web/tests/**`                                                                                                                                                                                                                                                          |

Le socle (intégrateur) garde aussi `apps/worker/**`, `packages/observability/**`,
`packages/test-utils/**` et `packages/database/src/test-support.ts` ; un lot qui a besoin d'un
utilitaire de test commun le demande.

## 4. Points d'extension posés par le socle

### API

- `routes/registry.ts` compose un plugin vide par lot :
  `identityRoutes` (L1), `organizationRoutes`, `userRoutes`, `auditRoutes` (L2), `iamRoutes` (L3),
  `oauthRoutes` (L4). Chaque plugin est déjà préfixé par `/api/v1` et reçoit `RouteDependencies`
  (`db`, `auth`, `guards`, `clock`, `keyring`, `redis`, `logger`, `metrics`, `authBaseUrl`,
  `publicOrigin`, `iamInvalidation`, `accessTokenVerifier`). L5 et L6 n'exposent aucune route d'API.
- Chaque route déclare `params`, `query`, `body` et `response` avec les schémas de
  `@neotamia/ntauth-contracts`, et `detail: routeAccess("PA" | "Org:admin" | ...)` : la table des
  routes PA de SEC-26 et les matrices de SEC-27 et SEC-29 sont générées à partir de cette métadonnée.
- Erreurs : lever `new DomainError("CODE", { detail?, issues? })` (catalogue gelé
  `packages/contracts/src/problems.ts`). Le hook d'erreur appelle `problemOf`, seule fabrique RFC 9457
  (SEC-18). Ne jamais importer `problem` d'Elysia ailleurs que dans `http/problem.ts`.
- Type `App` (NTAUTH-139) : un hook qui renvoie un problème est typé `unknown`, et une route ne
  déclare que les schémas d'erreur dont le client a besoin, sinon chaque route les recopie dans
  `apps/api/dist/app.d.ts` (limite TS7056 vers 1 Mo, garde `bun run types:size`). Règle complète :
  [`app-type.md`](./app-type.md).
- Gardes (`http/guards.ts`) : `requireSession`, `requirePlatformAdmin(request, { elevated })`
  (428 sans enrôlement, `403 MFA_CHALLENGE_REQUIRED` sans élévation, lue dans
  `session.mfa_verified_until`), `requireOrgRole(request, orgId, "admin" | "owner" | "member")`
  (404 hors organisation, 403 rôle insuffisant, platform admin élevé accepté),
  `requireServiceOwner(request, serviceKey)`. Les règles fines owner/admin (SEC-12) restent dans L2.
- `request-context.ts` : `requestIdOf(request)` donne l'UUID serveur de la requête, à passer à
  `recordAudit`. L'en-tête client `X-Request-Id` n'est jamais lu.
- Mutations `/api/v1` : la garde CSRF (Origin dans `TRUSTED_ORIGINS`, puis JSON) s'applique avant
  le routage. Aucune authentification Bearer pour les mutations.
- Better Auth core : `auth/better-auth.ts` (email et mot de passe, pas d'inscription, pas d'IP,
  user agent réduit, `cookieCache` désactivé, colonnes `status` et `mfaVerifiedUntil` en
  `additionalFields` avec `input: false`). L4 injecte ses plugins et ses chemins via
  `auth/oauth/index.ts` (`createOAuthExtension()` renvoie `{ plugins, authPaths }`). Tout chemin
  `/api/auth/*` hors liste blanche répond `404 NOT_FOUND`.
- Rate limiting : L1 écrit les règles dans `security/rate-limit/rules.ts` (type `RateLimitRule`
  de `types.ts` : `id`, `methods`, `path`, `limit`, `windowSeconds`, `subject()`). Le sujet est haché
  avant d'atteindre Redis ; `RATE_LIMIT_<ID>=<limite>/<secondes>` surcharge une règle. Redis en
  panne : repli mémoire par processus et log `rate_limit.degraded` (SEC-28).
- Démarrage refusé si `BETTER_AUTH_SECRET` est présent, si une clé `jwks` n'est déchiffrable par
  aucune version de `BETTER_AUTH_SECRETS`, ou si une valeur chiffrée en base utilise une version
  absente de `DATA_ENCRYPTION_KEYS` (SEC-15).

### Base de données

- Schéma complet de la spec 3.5 dans `packages/database/src/schema/` (tables Better Auth 1.7.32 au
  singulier, adapter `relations-v2`), migrations `20261224235824_init`,
  `20261224235833_immutability_triggers`, `20261225104631_offline_revocations`,
  `20261225133956_auth_generation` et `20261225173440_client_tokens_valid_after`, chacune avec
  `down.sql` (rollback opérateur).
- `recordAudit(tx, { action, outcome, actor, requestId, resourceType, ... })` dans la transaction de
  la mutation. Chaque lot déclare ses actions et la liste blanche de leurs métadonnées dans son
  fichier `packages/database/src/audit-actions/<lot>.ts` ; une clé hors liste est ignorée, une action
  inconnue lève une erreur.
- `transactWithEmail(db, keyring, async (tx, outbox) => ...)` : mutation et email dans la même
  transaction. Gabarits : `email.invitation`, `email.password_reset`, `email.mfa_changed`,
  `email.mfa_reset` (variables dans `EmailTemplateVariables`, toutes chiffrées).
- Trousseau : `keyring.encrypt("totp" | "outbox", texte)` produit `v<n>:<iv>:<ct>` ; le worker
  rechiffre progressivement vers la version active.
- Dépôts par domaine : `@neotamia/ntauth-database/repositories/<domaine>` (export par sous-chemin,
  aucun lot n'édite `src/index.ts`).

### Interfaces gelées (stubs `NotImplementedError` jusqu'au lot propriétaire)

| Interface                                                        | Fichier                                                   | Implémentée par | Consommée par             |
| ---------------------------------------------------------------- | --------------------------------------------------------- | --------------- | ------------------------- |
| `getActiveMembership(db, userId, orgId)`                         | `repositories/organizations/index.ts`                     | L2              | L4                        |
| `listEligibleOrganizations(db, userId, service)`                 | idem                                                      | L2              | L4                        |
| `revokeUserAuthState(tx, userId)`                                | `repositories/users/index.ts`                             | L2              | L2                        |
| `hasActiveServiceGrant(db, { userId, organizationId, service })` | `repositories/iam/index.ts`                               | L3              | L4                        |
| `revokeMemberIamState(tx, orgId, userId)`                        | idem                                                      | L3              | L2                        |
| `IamInvalidation.invalidate(scopes)`                             | idem (type), `apps/api/src/iam/cache.ts` (implémentation) | L3              | L2, L3                    |
| `AccessTokenVerifier.verify(token)`                              | `apps/api/src/auth/access-token.ts`                       | L4              | L3                        |
| `RateLimitRule`                                                  | `apps/api/src/security/rate-limit/types.ts`               | L1              | tous                      |
| `bootstrapPlatformAdmin(db, { email, name, passwordHash })`      | `packages/database/src/bootstrap-admin.ts`                | L1              | CLI `db:bootstrap-admin`  |
| `session.mfa_verified_until`                                     | schéma                                                    | L1 (écriture)   | gardes du socle (lecture) |

Doubles de test : `createRecordingIamInvalidation` (`@neotamia/ntauth-database/test-support`) et
`createTestAccessTokens(issuer)` qui signe et vérifie des access tokens ES256 de test
(`apps/api/tests/support/access-token.ts`). Supports d'intégration de l'API : `createTestRuntime`,
`createUserWithPassword`, `signIn`, `browser` (`apps/api/tests/support/`). Depuis l'intégration, le
runtime utilise le vérificateur réel de L4 et L4 lit les dépôts de L2 et L3 (aucune doublure).

### Web

- Client d'API unique : `useApi()` (`api` = client Eden typé de `packages/api-client`, `call()` =
  gestion globale : 401 vers `/sign-in?redirect=`, 428 vers l'enrôlement MFA, 403
  `MFA_CHALLENGE_REQUIRED` ouvre `StepUpDialog` et rejoue une fois). Les endpoints Better Auth passent
  par `useAuthSession()`.
- Erreurs typées `ApiError` (`code`, `requestId`, `issues`, `retryAfterSeconds`) ; textes dans
  `app/lib/messages.ts`, seule table de traduction (un code non traduit casse le typecheck).
- `safeRedirect()` pour tout paramètre `redirect` ; middleware `auth` ; layouts `public`, `account`,
  `admin` ; CSP à nonce en production ; `html[data-hydrated]` pour les tests navigateur.

## 5. Processus de changement du schéma et des contrats

- Schéma et migrations : propriété exclusive de l'intégrateur. Un lot ajoute une entrée dans
  [`schema-requests.md`](./schema-requests.md) (table, colonne, contrainte, raison, lot). L'intégrateur
  regroupe, génère une migration à la fois sur `rewrite/v2` (`bun run db:generate`, `down.sql`
  écrit à la main, SQL relu), puis les lots rebasent. Toute montée de Better Auth relance
  `bunx auth@<version> generate` et le test de contrat `better-auth-schema.integration.test.ts`.
- Contrats : chaque lot possède son fichier dans `packages/contracts/src`. Changement additif : libre,
  signalé au lot L6. Changement cassant : interdit sans l'accord de L6. `common.ts`, `enums.ts` et
  `problems.ts` sont gelés.
- `packages/permissions` appartient à L3 après le socle ; toute évolution de son API publique est
  additive et annoncée (L5 et L6 la consomment).

## 6. Par lot : ce qui est prêt et par où commencer

- **L1** : contrat `identity.ts`, gardes MFA, colonne d'élévation, trousseau `totp`, outbox et
  gabarits MFA, store de rate limit, générateur TOTP de test (`@neotamia/ntauth-test-utils`).
  Commencer par `bootstrapPlatformAdmin` et les routes `/mfa/*` (débloquent tous les tests PA), puis
  `rules.ts` (SEC-09, SEC-25).
- **L2** : contrats, schéma, gardes, `recordAudit`, `transactWithEmail`, gabarit d'invitation.
  Commencer par `getActiveMembership` et `listEligibleOrganizations` (attendues par L4), puis
  invitations et règles owner/admin (SEC-12).
- **L3** : `@neotamia/permissions` porté (validation, évaluateur, glob linéaire, corpus de fixtures),
  contrat `iam.ts`, double `createTestAccessTokens`. Commencer par `hasActiveServiceGrant`,
  `revokeMemberIamState` et `IamInvalidation` dans `iam/cache.ts`, puis effective-policies.
- **L4** : versions Better Auth épinglées, tables OAuth, liste blanche extensible, mesures du spike
  (`spike-s0.md`). Commencer par `createOAuthExtension()` (plugins `jwt` ES256 et `oauthProvider` avec
  les durées de SEC-21, chemins OAuth), `better-auth-internals.ts`, puis les endpoints de 5.2
  (`/oauth/clients/:id/public`, `authorization-context`, `organization-selection`) pour débloquer L6.
- **L5** : paquet réservé, `jose` et `@neotamia/permissions` déclarés, `elysia` en peer, contrats
  `AccessTokenClaimsSchema` et `EffectivePoliciesSchema` pour les tests de parité. Commencer par
  `createNTAuthVerifier` (2.7) avec un faux serveur NTAuth en test unitaire ; le workflow de
  publication est à demander à l'intégrateur.
- **L6** : squelette, client d'API, table des messages, page `/sign-in` fonctionnelle, E2E
  Playwright. Commencer par les écrans de 5.2 (`/sign-in` complet, `/select-organization`,
  `/consent`) sur les contrats `oauth.ts`, avec un adaptateur de client en mémoire en attendant L4.

## 7. Écarts avec la spec

1. `tooling/check-duplicates.ts` accepte une seconde copie de `vue` : Better Auth déclare `vue` en
   pair optionnel et Bun le résout contre TypeScript 7 dans `apps/api`, alors que `apps/web` le résout
   contre l'alias TypeScript 6. L'API n'importe jamais `vue`. Exception nommée et justifiée dans
   l'outil.
2. `packages/contracts/src/enums.ts` (gelé) regroupe les énumérations partagées (`PlatformRole`,
   `MfaState`, `OrganizationRole`, `OrganizationStatus`, `MembershipStatus`, `UserStatus`) : les
   placer dans `identity.ts`, `organizations.ts` et `users.ts` comme dans la spec créait des imports
   circulaires.
3. TypeBox 1 n'a plus `Type.Composite` : `ExtendObject` (dans `common.ts`) fusionne deux objets
   fermés. `UpdateOAuthClientSchema` est écrit explicitement (avec `disabled`) au lieu de
   `Partial(Omit(...))`.
4. Le template de départ contient déjà `packages/api-client` et `DateTimeSchema` en `Type.Codec`
   (D5 résolu) : les contrats utilisent directement le codec.
5. Les doubles des interfaces gelées sont dans `@neotamia/ntauth-database/test-support` et
   `apps/api/tests/support`, pas dans `packages/test-utils` : `test-utils` ne peut pas dépendre de
   `database` sans cycle.
6. La CLI de bootstrap est `apps/api/src/cli/bootstrap-admin.ts` (`bun run db:bootstrap-admin`) :
   elle a besoin du hachage Better Auth et, pour SEC-35, du plugin `jwt`. Le fichier L1
   `packages/database/src/bootstrap-admin.ts` porte la fonction de dépôt (stub).
7. Release Please ne versionne que les cinq composants de la spec (api, web, worker, permissions,
   elysia-auth) ; `contracts`, `database` et `api-client` sont privés et ne sont plus publiés.
8. Les actions d'audit et leurs listes blanches sont réparties dans
   `packages/database/src/audit-actions/<lot>.ts` (un fichier par lot) pour respecter la propriété
   des fichiers ; `audit.ts` les fusionne.
9. Email : toutes les variables de gabarit (pas seulement destinataire et lien) sont chiffrées ;
   `payload` en clair ne contient que le gabarit et la langue.
10. `@elysia/cors` n'est plus utilisé par l'API : le navigateur passe par une seule origine, et le
    CORS sans credentials des endpoints OAuth (`OAUTH_CORS_ORIGINS`) est appliqué dans `app.ts`.
11. `requireOrgRole` répond `403 FORBIDDEN` à un membre dont le rôle est insuffisant (il connaît
    déjà l'organisation) et `404` à toute personne hors de l'organisation, conformément à 1.3.
12. `packages/permissions` et `packages/elysia-auth` sont sous `GPL-3.0-only` (licence du dépôt) ;
    leurs `exports` pointent sur `src` dans le monorepo. Licence à confirmer par le propriétaire et
    manifeste de publication (dist, versions exactes) à produire par L5.
13. Le logger expurge tout champ dont le nom évoque un secret (`token`, `password`, `code`,
    `secret`...) : nommer les champs de log en conséquence (par exemple `errorCode` reste lisible).
14. Nook interdit les références cycliques : `AUTH_BASE_URL` et `TRUSTED_ORIGINS` sont écrits en dur
    (`https://web.ntauth.localhost`) dans `nook.toml` ; un worktree isolé les surcharge dans
    `nook.local.toml`.
15. Ports par défaut déplacés (5432, 6379, 8080 et 3100 sont pris localement) : PostgreSQL 55632,
    Redis 56479, API 58080, worker 58081, E2E 58100 et 58180. Volume `postgres18-data`.
16. Les endpoints Better Auth (`/api/auth/sign-in/email`...) gardent le format d'erreur de Better
    Auth (`{ code, message }`) ; seuls `/api/v1`, `/health`, `/ready` et le 404 de la liste blanche
    répondent en RFC 9457.
17. Playwright démarre ses serveurs avant tout `globalSetup` : la préparation de la base E2E
    (migrations, purge, utilisateur) s'exécute dans la commande de démarrage de l'API de test
    (`apps/api/tests/support/e2e-seed.ts`).
18. CI : les workflows se déclenchent aussi sur `rewrite/v2` ; nouvelles variables `TEST_REDIS_URL`.

## 8. Phase d'intégration (6.4)

Faite le 2026-12-25 : voir [`integration.md`](./integration.md) (branchements, décisions, commandes de
test dont la stack Nook en HTTPS, tickets ouverts) et [`docs/operations/`](../operations/README.md).

## 9. Mise en production

Plan, données de la v1 et checklist : [`mise-en-production.md`](./mise-en-production.md).
