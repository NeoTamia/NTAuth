# Phase d'intégration (spec 6.4)

Compte rendu de l'intégration des lots L1 à L6 sur `rewrite/v2` (2026-12-25). La revue de sécurité
finale reste à faire par un autre agent, sur le commit candidat.

## 1. Branchements dans les fichiers gelés

| Point                                             | Où                                                                     | Fait                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Vérificateur réel de L4 pour `effective-policies` | `apps/api/src/runtime.ts`                                              | `createNTAuthAccessTokenVerifier({ db, issuer, clock })` ; `rejectingAccessTokenVerifier` supprimé                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Logger du runtime pour l'invalidation IAM         | idem                                                                   | `createIamInvalidation(redis, { logger })`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Doublure d'annuaire de L4                         | `auth/oauth/context.ts`, `test-support.ts`                             | `MembershipDirectory`, `useDirectory` et `createMembershipDirectoryDouble` supprimés ; L4 lit les dépôts de L2 et L3 ; les tests OAuth écrivent de vrais memberships et grants                                                                                                                                                                                                                                                                                                                                                                                           |
| Auteur des révocations IAM                        | `repositories/organizations/members.ts`, `repositories/users/index.ts` | `revokeMemberIamState(..., { actorUserId })` ; `{ kind: "member" }` déjà publié après le commit ; test e2e de retrait réactivé                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Première clé de signature (SEC-35)                | `apps/api/src/cli/bootstrap.ts`, `bootstrap-admin.ts`                  | `ensureSigningKey` dans la CLI, avec la composition Better Auth de l'API ; saisie interactive en terminal (mot de passe masqué)                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Scripts racine                                    | `package.json`                                                         | `db:reset-mfa`, `db:seed:ntscout`, `test:chaos`, `test:load`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Limites des invitations                           | `security/rate-limit/rules.ts`                                         | déjà écrites par L1 ; tests SEC-25 ajoutés                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Audits `auth.sign_in` et `rate_limit.locked`      | `auth/better-auth.ts`, `app.ts`, `security/rate-limit/*`               | voir 2                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Refus des gardes du socle                         | `app.ts`, `errors.ts`                                                  | voir 2                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| SEC-26                                            | `identity/platform-routes.integration.test.ts`                         | une entrée `FIXTURES` par route PA de L2, L3 et L4 (corps et paramètres)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Web                                               | `useApi()`, `lib/api/contract.ts`                                      | transtypage retiré (types Eden réels), `repair.ts` supprimé ; seul écart révélé : la création de client OAuth renvoie `{ client, clientSecret }` ; `/select-organization` et `/consent` traitent le `422 /oauthQuery` de L4 comme une requête expirée                                                                                                                                                                                                                                                                                                                    |
| Proxy Nitro                                       | `apps/web/server/middleware/api-proxy.ts`                              | **bug corrigé** : le proxy suivait lui-même le `302` d'`authorize` et demandait `/sign-in` à l'API (`404`) ; aucun parcours OAuth ne pouvait démarrer en dev, Compose ou E2E                                                                                                                                                                                                                                                                                                                                                                                             |
| Erreur de types des `.aot.ts`                     | `packages/database`, `packages/contracts`                              | les doublons de noms (`MfaState`, `OrganizationRole`, `OrganizationStatus`, `MembershipStatus`, `UserStatus`, `MfaEnrollmentStarted`, `AuthorizationContext`, `OAuthScope`) sont déclarés une seule fois. L'erreur suivante (`'table' does not exist in type '{ isSingleTable?: boolean }'`) vient de `drizzle-orm` 1.0.0-rc.6 (son JS ne suit pas son `.d.ts`) : non corrigeable ici, à signaler en amont. L'avertissement équivalent de `packages/api-client` vient d'Elysia. Aucun impact : rien n'est compilé en `--aot`. Déclarations de `App` : 866 Ko, inchangées |

## 2. Décisions prises pendant l'intégration

1. **Refus des gardes du socle : audités, sans doublon.** Un `403 FORBIDDEN` refusé par
   `requirePlatformAdmin`, `requireOrgRole` ou `requireServiceOwner` à un utilisateur authentifié, que
   le domaine n'a pas déjà audité avec son action métier, devient un événement `authorization.denied`
   (méthode, motif de route enregistré, jamais d'identifiant ni de query). Les lots marquent les refus
   qu'ils auditent (`markDenialAudited`, L2 et L3). Non audités : `401` (pas d'acteur), `404` (un
   tiers n'apprend rien et l'énumération ne remplit pas l'audit), `428` et `403
MFA_CHALLENGE_REQUIRED` (parcours normal de step-up, déjà audité par `mfa.challenge`).
2. **`rate_limit.locked`** : seulement pour les règles qui verrouillent un compte ou un identifiant
   (`auth_sign_in`, `auth_sign_in_lockout`, `password_reset`, `invitation_accept`, `oauth_token`), une
   fois par sujet et par fenêtre (le premier rejet), sans le sujet. Les règles par IP ne sont pas
   auditées (un flot ne doit pas remplir l'audit) ; elles restent visibles en métriques.
3. **`auth.sign_in`** : succès (acteur, session) et refus (`invalid_credentials` ou
   `account_inactive`, compte visé par ID quand il existe, jamais l'email ni le mot de passe). Better
   Auth possède la transaction de connexion : l'événement est écrit juste après, et une panne d'audit
   ne bloque jamais la connexion. `auth.sign_out`, `session.revoked` et `sessions.revoked` (Better
   Auth) restent non écrits (ticket T5).
4. **Seed E2E sur la base de dev** : `E2E_SEED_TARGET=development` vide la base seulement si elle ne
   contient que ses fixtures, et purge les seules clés `ntauth:rl:*` du Redis de dev.

## 3. Choix de L4 soumis au propriétaire

### 3.1 Refresh token et `offline_access` : décidé le 2026-12-25 (sémantique OIDC standard)

L4 exigeait une session NTAuth vivante pour tout refresh, `offline_access` compris. Le propriétaire
retient la sémantique standard (détail et liste des révocations : décision 3 de
[`l4-oauth.md`](./l4-oauth.md)) :

- **sans `offline_access`** : pas de refresh token à l'échange du code ; l'access token, et un refresh
  dont le `scope` retire `offline_access`, vivent avec la session (déconnexion, logout OIDC,
  révocation ou expiration de la session) ;
- **avec `offline_access`** : la famille survit à la déconnexion et à la fin de la session ; 30 jours
  par refresh token, recomptés à chaque rotation ; rotation et détection de rejeu inchangées ;
- **fin d'une famille offline** : rejeu, révocation RFC 7009 par le RP, suspension, désactivation ou
  suppression du compte, révocation par un platform admin, changement ou réinitialisation du mot de
  passe, membership suspendu ou retiré, organisation suspendue, client désactivé ; les contrôles
  d'émission (utilisateur actif, membership, organisation, grant, audience, scope) restent faits à
  chaque refresh, donc un grant révoqué refuse aussi le refresh suivant ;
- **access token** : `sid` facultatif (absent après un refresh offline une fois la session finie),
  accepté tant que la session vit ou, avec `offline_access`, tant que la famille vit ;
  `oauth_token_revocations.session_id` nullable (migration `20261225104631_offline_revocations`).

Écart restant : aucune route ne permet à l'utilisateur de révoquer lui-même un consentement ou le
grant d'une application (ni la spec 5 ni la liste blanche n'en prévoient).

### 3.2 Redirect URIs : décidé le 2026-12-25 (boucle locale en `http`)

`https` partout, `http` seulement sur `localhost`, `127.0.0.1` et `[::1]`, sur n'importe quel port et
dans tous les environnements (SEC-34, RFC 8252). URI absolue et normalisée, sans fragment, joker ni
identifiants, aucun autre schéma ; comparaison exacte à l'autorisation (décision 7 de
[`l4-oauth.md`](./l4-oauth.md)).

### 3.3 Choix encore en attente

| Choix                                                 | Effet                                                        | Alternative                    |
| ----------------------------------------------------- | ------------------------------------------------------------ | ------------------------------ |
| Révocation d'un token inconnu ou déjà révoqué : `200` | conforme à RFC 7009 2.2 ; Better Auth 1.7.32 répondait `400` | garder le `400` de Better Auth |

## 4. Tests ajoutés et commandes

| Commande                              | Contenu                                                                                                                                                                                                                                                                                                   |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bun run test:integration`            | + SEC-02 et SEC-19 sur le vrai flux (L5), P5 retrait réel, SEC-25 limites d'invitation, SEC-27 sign-in, verrous et refus des gardes, SEC-35 bootstrap                                                                                                                                                     |
| `bun run test:chaos`                  | SEC-28 réel : Redis arrêté puis `docker restart`, PostgreSQL arrêté ; projet Compose `ntauth-chaos` dédié, supprimé à la fin                                                                                                                                                                              |
| `bun run test:e2e`                    | API, build de production du web, worker, resource server de L5, RP NTScout HTTPS : P7 complet et variantes (SEC-08), rejeux (SEC-21), SEC-22, P7 étape 10, SEC-07, SEC-30, et les parcours de L6 sur données réelles (P2, P3 avec le vrai email via Mailpit, P4, P5, P10, compte, MFA), desktop et mobile |
| `bun run test:load`                   | SEC-16 ; preuve `docs/operations/evidence/2026-12-25-load-local.md` ; job manuel `load-smoke`                                                                                                                                                                                                             |
| `deploy/scripts/smoke-production.sh`  | SEC-33 : images construites, Compose de production, P1 en conteneur, routage public                                                                                                                                                                                                                       |
| `cd apps/web && bunx playwright test` | suite de L6 sur l'adaptateur en mémoire (inchangée, verte)                                                                                                                                                                                                                                                |

### Stack Nook en HTTPS (domaines réels)

Base et Redis de dev (`docker compose up -d postgres redis`, volume `postgres18-data`), puis :

```sh
# fichier hors dépôt : E2E_USER_EMAIL, E2E_USER_PASSWORD, E2E_ADMIN_TOTP_SECRET (base32),
# E2E_RP_ORIGIN=https://ntscout.ntauth.localhost
E2E_SEED_TARGET=development bun --env-file=.env --env-file=<e2e.env> apps/api/tests/support/e2e-seed.ts
bun run dev                                    # web, api, worker.ntauth.localhost
nook ca export /tmp/caddy-ca.pem               # pour les appels HTTPS sortants de Bun et de Node
# config Nook à une app (format_version = 1, name = "reports.ntauth" / "ntscout.ntauth"), hors workspace :
NODE_EXTRA_CA_CERTS=/tmp/caddy-ca.pem NTAUTH_BASE_URL=https://web.ntauth.localhost \
  nook run --config <reports>/nook.toml -- bun "$PWD/tooling/e2e/resource-server/server.ts"
NODE_EXTRA_CA_CERTS=/tmp/caddy-ca.pem NTAUTH_ISSUER=https://web.ntauth.localhost/api/auth \
  RESOURCE_SERVER=https://reports.ntauth.localhost \
  nook run --config <ntscout>/nook.toml -- bun "$PWD/tooling/e2e/ntscout-rp/server.ts"
NODE_EXTRA_CA_CERTS=/tmp/caddy-ca.pem bun --env-file=<e2e.env> playwright test -c playwright.nook.config.ts
```

Résultat le 2026-12-25 : 46 tests verts, 6 ignorés (en-têtes SEC-30 : la CSP à nonce n'existe qu'en
build de production, vérifiée par `test:e2e`), limites de débit actives. Arrêt :
`nook stop <hostname>` pour chaque hôte, puis la session `bun run dev`.

## 5. Tickets ouverts

| #   | Sujet                                                                                                                                                                                                                                                                                                                                                                                                      | Lien           |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| T1  | Mesure de charge en staging (VPS cible), versionnée dans `evidence/`                                                                                                                                                                                                                                                                                                                                       | SEC-16, 8.3    |
| T2  | Matrice SEC-27 générée depuis le registre pour toutes les mutations (L1 et L2 aujourd'hui testés route par route)                                                                                                                                                                                                                                                                                          | SEC-27, TM-05  |
| T3  | Capture des logs pendant P3 (SEC-31 ne couvre que P7)                                                                                                                                                                                                                                                                                                                                                      | SEC-31, TM-06  |
| T4  | Rotation de `BETTER_AUTH_SECRETS` : révoquer les sessions et auditer `auth.secret.rotated`. Décision 3.1 prise : les familles `offline_access` survivent à cette révocation et à la rotation (refresh tokens hachés sans le secret) ; une rotation planifiée les garde, une rotation pour compromission doit aussi les révoquer, sur option explicite, avec leur nombre dans l'audit (YouTrack NTAUTH-128) | SEC-15, TM-19  |
| T5  | Audits `auth.sign_out`, `session.revoked`, `sessions.revoked` (hooks Better Auth)                                                                                                                                                                                                                                                                                                                          | SEC-27         |
| T6  | Exercice de restauration chronométré, timer systemd des sauvegardes et métrique `ntauth_backup_last_success_timestamp_seconds`                                                                                                                                                                                                                                                                             | TM-15          |
| T7  | SBOM et signature des images ; workflow `npm-release` de `@neotamia/elysia-auth` et `@neotamia/permissions` (L5)                                                                                                                                                                                                                                                                                           | TM-12, 8.3     |
| T8  | Demandes de contrats de L6 : date d'enrôlement MFA (`MfaStatusSchema`, `MeSchema`), `GET /groups/:groupId`, `GET /services/:serviceKey`, lecture des jobs email en échec pour `/admin`                                                                                                                                                                                                                     | L6             |
| T9  | Erreur de types de `drizzle-orm` 1.0.0-rc.6 dans le bundle `.aot.ts` (amont)                                                                                                                                                                                                                                                                                                                               | 6.4            |
| T10 | PostgreSQL arrêté : la garde de session répond `401` (fermé, mais renvoie l'utilisateur vers la connexion) ; préférer `503`                                                                                                                                                                                                                                                                                | SEC-28         |
| T11 | Porter le reste de la suite navigateur de L6 (adaptateur en mémoire) sur l'API réelle, scénario par scénario                                                                                                                                                                                                                                                                                               | L6             |
| T12 | `smoke-production.sh` et `test:chaos` dans la CI (jobs manuels)                                                                                                                                                                                                                                                                                                                                            | SEC-28, SEC-33 |
| T13 | Badge « Mode administrateur : 11 min » vu juste après l'élévation (arrondi par excès du décompte côté web)                                                                                                                                                                                                                                                                                                 | L6             |
