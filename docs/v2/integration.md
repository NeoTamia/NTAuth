# Phase d'intégration (spec 6.4)

Compte rendu de l'intégration des lots L1 à L6 sur `rewrite/v2` (2026-12-25). La revue de sécurité
finale a été faite le même jour sur `06879a0` ; ses constats et leurs correctifs sont en section 6.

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
| Erreur de types des `.aot.ts`                     | `packages/database`, `packages/contracts`                              | les doublons de noms (`MfaState`, `OrganizationRole`, `OrganizationStatus`, `MembershipStatus`, `UserStatus`, `MfaEnrollmentStarted`, `AuthorizationContext`, `OAuthScope`) sont déclarés une seule fois. L'erreur suivante (`'table' does not exist in type '{ isSingleTable?: boolean }'`) est un défaut de Bun 1.5.0, déclenché par le JS de `drizzle-orm` : issue à publier, `upstream/drizzle-aot.md`. L'avertissement équivalent de `packages/api-client` vient d'Elysia. Aucun impact : rien n'est compilé en `--aot`. Déclarations de `App` : 866 Ko, inchangées |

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
   Auth, T5) suivent la même règle : un événement par requête qui a fini au moins une session (ou,
   pour `revoke-sessions` et `revoke-other-sessions`, par requête réussie, avec `count` et `scope`
   `all` ou `others`), compté sur les sessions vraiment supprimées ; rien sans session vivante (pas
   d'acteur) ni pour le token d'une session inconnue ou d'un autre utilisateur (comme un `404`) ;
   jamais de token de session. La révocation par un platform admin garde son seul
   `user.sessions_revoked`.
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
| `bun run test:integration`            | + SEC-02 et SEC-19 sur le vrai flux (L5), P5 retrait réel, SEC-25 limites d'invitation, SEC-27 sign-in, verrous, refus des gardes et matrice de toutes les mutations du registre, SEC-31 logs de P3 (API et worker), SEC-35 bootstrap                                                                     |
| `bun run test:chaos`                  | SEC-28 réel : Redis arrêté puis `docker restart`, PostgreSQL arrêté (garde de session en `503 NOT_READY`) ; projet Compose `ntauth-chaos` dédié, supprimé à la fin ; job manuel `resilience`                                                                                                              |
| `bun run test:e2e`                    | API, build de production du web, worker, resource server de L5, RP NTScout HTTPS : P7 et ses variantes (SEC-08), SEC-21, SEC-22, P7 étape 10, SEC-07, SEC-30, et toute la suite navigateur de L6 sur données réelles (P2, P3 et P4 par Mailpit, P5, P10, compte, MFA, administration), desktop et mobile. |
| `bun run test:load`                   | SEC-16 ; preuve `docs/operations/evidence/2026-12-25-load-local.md` ; job manuel `load-smoke`                                                                                                                                                                                                             |
| `deploy/scripts/smoke-production.sh`  | SEC-33 : images construites, Compose de production, P1 en conteneur, routage public ; job manuel `resilience`                                                                                                                                                                                             |
| `cd apps/web && bunx playwright test` | retirée : la suite de L6 tourne sur la vraie API dans `test:e2e` (NTAUTH-135)                                                                                                                                                                                                                             |

`test:e2e` écoute sur 58100 (web), 58180 et 58181 (API, worker), 58190 (resource server) et 58143
(RP). Pour lancer la suite depuis plusieurs worktrees en même temps, `E2E_PORT_OFFSET=<n>` décale
tous ces ports de `n`.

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

Le seed vide la base et chaque passage consomme ses données (comptes supprimés, accès révoqués,
clés tournées) : relancer le seed, puis l'API, avant chaque passage. Avec plusieurs worktrees, le mode
worktree de Nook (`nook run --worktree=<label> --runner -- …`) préfixe les hôtes (`web.<label>.ntauth.localhost`,
`<label>.ntscout.ntauth.localhost` pour une config à une app) : les reporter dans `nook.local.toml`
(origines de l'API et du web), `E2E_RP_ORIGIN` et `E2E_WEB_ORIGIN`.

Résultat le 2026-12-25 : 46 tests verts, 6 ignorés (en-têtes SEC-30 : la CSP à nonce n'existe qu'en
build de production, vérifiée par `test:e2e`), limites de débit actives. Arrêt :
`nook stop <hostname>` pour chaque hôte, puis la session `bun run dev`.

Après le portage de la suite de L6 (NTAUTH-135), le 2026-12-25 : 83 tests verts, 9 ignorés (les six
en-têtes SEC-30, les deux parcours clavier en mobile, la navigation mobile en desktop). Sous forte
charge, Nuxt en mode dev peut dépasser 60 s avant l'hydratation, et Chromium coupe les requêtes en
cours (`ERR_NETWORK_CHANGED`) quand des réseaux Docker apparaissent : ces tests passent en relance.

## 5. Tickets ouverts

| #   | Sujet                                                                                                                                                                                                                                                                                                                                                                                                      | Lien           |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| T1  | Mesure de charge en staging (VPS cible), versionnée dans `evidence/`                                                                                                                                                                                                                                                                                                                                       | SEC-16, 8.3    |
| T2  | Matrice SEC-27 générée depuis le registre pour toutes les mutations (L1 et L2 aujourd'hui testés route par route)                                                                                                                                                                                                                                                                                          | SEC-27, TM-05  |
| T3  | Capture des logs pendant P3 (SEC-31 ne couvre que P7)                                                                                                                                                                                                                                                                                                                                                      | SEC-31, TM-06  |
| T4  | Fait (NTAUTH-128) : après le redéploiement, `bun run auth:secret-rotated` (`cli/secret-rotated.js` dans l'image) écrit `auth.secret.rotated` ; `--mode scheduled` garde sessions et familles, `--mode emergency` supprime les sessions et, avec `--revoke-offline-families`, révoque les familles `offline_access` (génération V2-04), comptées à l'audit (`docs/operations/secret-rotation.md`, partie 1) | SEC-15, TM-19  |
| T5  | Fait (NTAUTH-129) : audits `auth.sign_out`, `session.revoked`, `sessions.revoked` (hooks Better Auth, décision 3 de la section 2)                                                                                                                                                                                                                                                                          | SEC-27         |
| T6  | Exercice de restauration chronométré, timer systemd des sauvegardes et métrique `ntauth_backup_last_success_timestamp_seconds`                                                                                                                                                                                                                                                                             | TM-15          |
| T7  | SBOM et signature des images ; workflow `npm-release` de `@neotamia/elysia-auth` et `@neotamia/permissions` (L5)                                                                                                                                                                                                                                                                                           | TM-12, 8.3     |
| T8  | Fait (NTAUTH-132) : `enrolledAt` dans `MfaStatusSchema` et `MeSchema.mfa`, `GET /groups/:groupId`, `GET /services/:serviceKey`, `GET /email-jobs` (PA) pour les alertes de `/admin`, voir [`l6-frontend.md`](./l6-frontend.md)                                                                                                                                                                             | L6             |
| T9  | Erreur de types de `drizzle-orm` 1.0.0-rc.6 dans le bundle `.aot.ts` (amont)                                                                                                                                                                                                                                                                                                                               | 6.4            |
| T10 | Fait (NTAUTH-134) : PostgreSQL injoignable, la garde de session répond `503 NOT_READY` au lieu de `401` (toujours fermée) ; `/api/auth/get-session` de Better Auth répond encore `null`                                                                                                                                                                                                                    | SEC-28         |
| T11 | Porter le reste de la suite navigateur de L6 (adaptateur en mémoire) sur l'API réelle, scénario par scénario                                                                                                                                                                                                                                                                                               | L6             |
| T12 | `smoke-production.sh` et `test:chaos` dans la CI (jobs manuels)                                                                                                                                                                                                                                                                                                                                            | SEC-28, SEC-33 |
| T13 | Badge « Mode administrateur : 11 min » vu juste après l'élévation (arrondi par excès du décompte côté web)                                                                                                                                                                                                                                                                                                 | L6             |
| T14 | Fait (NTAUTH-139) : les limites par route répondent `413 PAYLOAD_TOO_LARGE` (RFC 9457). Le type `App` ne recopie plus les erreurs du hook global dans chaque route (866 Ko, puis 290 Ko ; garde `bun run types:size` à 400 Kio), voir [`app-type.md`](./app-type.md)                                                                                                                                       |
| T15 | Fait (NTAUTH-140) : `oauth_client.tokens_valid_after` posé à chaque désactivation ; réactivé, le client ne fait revivre aucun access token d'`iat` antérieur ; délai côté resource server : cache de policies d'`elysia-auth`, 5 s par défaut, 30 s au plus (décision 15 de `l4-oauth.md`)                                                                                                                 |
| T16 | `@neotamia/elysia-auth` : signaler au démarrage l'option `environment` absente quand des policies utilisent `service.environment` (depuis V2-17, un `Deny` conditionné dessus s'applique alors toujours)                                                                                                                                                                                                   |

## 6. Audit de sécurité final et correctifs (2026-12-25)

Rapport : `.pocs/ntauth-v2-security-audit-2026-12-25.md` (hors dépôt), sur `06879a0`. Aucun constat
Critique ni Haut ; quatre Moyens, treize Bas et un point à valider, tous corrigés avec un test de
non-régression qui échoue sans le correctif (chemins relatifs à `apps/api/tests/integration/` sauf
mention).

| Constat | Correctif                                                                                                                                   | Commit               | Test                                                                              |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | --------------------------------------------------------------------------------- |
| V2-01   | `strictPath` ; tous les hooks lisent le chemin brut routé ; `//`, `;`, `\`, contrôles et encodages de non-réservés ou de séparateurs en 404 | `26c9919`            | `rate-limit-paths.integration.test.ts`                                            |
| V2-02   | STARTTLS obligatoire ou TLS implicite, TLS 1.2 minimum ; `SMTP_ALLOW_INSECURE=true` (Mailpit) refusé en production                          | `bb5fe5d`            | `apps/worker/tests/unit/mailer.test.ts`                                           |
| V2-03   | rotation `emergency` : clés publiées retirées du JWKS et du vérificateur sur-le-champ ; `scheduled` garde 24 h                              | `8bbb1fa`            | `oauth/admin.integration.test.ts` (« SEC-35 V2-03 »)                              |
| V2-04   | `user.auth_generation` incrémentée en tête de chaque révocation ; relue sous `FOR SHARE` après la rotation                                  | `a51218f`            | `oauth/refresh-race.integration.test.ts` (déterministe, 10/10)                    |
| V2-05   | hachage du mot de passe avant de refuser un compte inactif ; corps identique octet pour octet                                               | `01eaca7`            | `sign-in-timing.integration.test.ts`                                              |
| V2-06   | `client_id` du body différent du client Basic : `400 invalid_request`                                                                       | `6d24b04`            | `oauth/audit-v2.integration.test.ts`                                              |
| V2-07   | IAM en lecture seule pour les admins d'une organisation suspendue, statut relu dans la transaction                                          | `aa20b0f`            | `iam/suspended-organization.integration.test.ts`                                  |
| V2-08   | body au-delà de 16 Kio refusé sur les routes dont le sujet est lu dans le body (`RateLimitRule.maxBodyBytes`)                               | `6f2889c`            | `body-limits.integration.test.ts`                                                 |
| V2-09   | sujet de session lu comme Better Auth (un nom, première occurrence, décodé) ; plafonds `password_change_ip`, `mfa_enrollment_ip`            | `d6a79f7`            | `rate-limit-session.integration.test.ts`                                          |
| V2-10   | `DisplayNameSchema` refuse contrôles et séparateurs de ligne ; le worker aplatit les noms                                                   | `24ee6c9`            | `identity/passwords.integration.test.ts`, `apps/worker/tests/unit/worker.test.ts` |
| V2-11   | cache de policies d'`elysia-auth` indexé aussi par `jti`                                                                                    | `29a5efa`            | `packages/elysia-auth/tests/unit/policies.test.ts`                                |
| V2-12   | désactivation : familles et access tokens stockés révoqués, vérificateur qui lit `disabled`, émission en vol abandonnée                     | `627a446`            | `oauth/audit-v2.integration.test.ts`, `oauth/refresh-race.integration.test.ts`    |
| V2-13   | userinfo : tout en-tête `Authorization` doit être un `Bearer` bien formé                                                                    | `9b38065`            | `oauth/audit-v2.integration.test.ts`                                              |
| V2-14   | audit : `\u0000` retiré, chaînes rendues bien formées ; seul un `tokenType` connu est enregistré                                            | `827206a`            | `oauth/audit-v2.integration.test.ts`                                              |
| V2-15   | statuts des platform admins lus par une seconde instruction, après le verrou                                                                | `ec86f36`            | `organizations/platform-admin-race.integration.test.ts` (déterministe)            |
| V2-16   | métriques étiquetées par route enregistrée, `unmatched` sinon                                                                               | `8daef31`            | `metrics.integration.test.ts`                                                     |
| V2-17   | conditions à trois états : un `Deny` indécidable s'applique, un `Allow` jamais                                                              | `febb636`            | `packages/permissions/tests/unit/evaluator.test.ts`                               |
| V2-NV1  | plafond de 1 Mio (Bun, Caddy `request_body`), limites par route avant le rate limiter, proxy Nitro en streaming                             | `6f2889c`, `1dc8c08` | `body-limits.integration.test.ts`, `apps/web/tests/e2e/body-limits.e2e.ts`        |

V2-NV1 validé : Caddy 2.11 transmet tel quel un body chunked ; avec `request_body max_size 1MiB`, un
body chunked de 24 Mio reçoit `413` et l'upstream n'en lit pas plus de 1 Mio (essai local avec
`caddy run` devant un serveur qui compte les octets lus). Nuxt derrière le catch-all ne lit aucun body
(aucune route serveur), et Caddy le borne aussi ; en développement et en E2E, le proxy Nitro refuse
une longueur déclarée au-delà de 1 Mio et transmet un body chunked en streaming.

### État SEC après correctifs

Les exigences jugées partielles par l'audit, et leur nouvel état :

| Exigence | Audit   | Après   | Raison                                                            |
| -------- | ------- | ------- | ----------------------------------------------------------------- |
| SEC-04   | partiel | tenu    | limite par IP des codes TOTP sans contournement de chemin (V2-01) |
| SEC-06   | partiel | tenu    | un NUL fourni par le client ne fait plus échouer l'audit (V2-14)  |
| SEC-09   | tenu    | tenu    | bodies bornés avant le rate limiter (V2-08, V2-NV1)               |
| SEC-16   | partiel | partiel | mesure en staging toujours à faire (T1)                           |
| SEC-24   | partiel | tenu    | V2-04, V2-11, V2-13 corrigés ; T15 corrigé (NTAUTH-140)           |
| SEC-25   | partiel | tenu    | V2-01, V2-05, V2-08, V2-09, V2-10 corrigés                        |
| SEC-27   | partiel | tenu    | V2-06, V2-14 corrigés                                             |
| SEC-28   | tenu    | tenu    | SMTP : TLS exigé (V2-02)                                          |
| SEC-29   | tenu    | tenu    | règle de suspension appliquée à l'IAM (V2-07)                     |
| SEC-34   | partiel | tenu    | V2-06, V2-12 corrigés ; T15 corrigé (NTAUTH-140)                  |
| SEC-35   | partiel | tenu    | rotation d'urgence immédiate (V2-03)                              |

Threat model (`docs/security/threat-model.md`) : TM-01, TM-02, TM-03, TM-05, TM-08, TM-10, TM-16 et
TM-19 citent les correctifs ; les risques résiduels listent les réserves ci-dessus.

Écarts et choix faits pendant les correctifs :

- Les bodies trop gros répondent `413 PAYLOAD_TOO_LARGE` (RFC 9457, T14 fait par NTAUTH-139) ;
  au-delà de 1 Mio, Bun et Caddy répondent `413` sans corps RFC 9457.
- V2-04 ajoute la colonne `user.auth_generation` (migration `20261225133956_auth_generation`, avec
  `down.sql`, voir `schema-requests.md`) ; la suspension d'une organisation entière n'incrémente pas
  la génération de chaque membre et s'appuie sur les contrôles de statut du refresh et des claims.
- V2-03 : le vérificateur relit les clés au plus tard toutes les 60 s, pour qu'une autre instance
  voie un retrait d'urgence.
- V2-09 : les règles sont construites par `createRateLimitRules({ secureCookies })`, le nom du cookie
  de session dépendant de l'environnement ; `RATE_LIMIT_RULES` reste exporté pour les tests.
- V2-17 change le résultat de policies existantes : un `Deny` conditionné sur un contexte que le
  resource server ne fournit pas s'applique désormais (fail-closed, spec 1.3 ; voir T16).
