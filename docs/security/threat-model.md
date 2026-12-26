# Threat model NTAuth v2

- Version : 2.0, réécrite à partir de `ntauth-v2-spec.md` (section 4) et de l'audit du 2026-12-25
- Date de revue : 2026-12-25, phase d'intégration (spec 6.4), commit de `rewrite/v2`
- Périmètre : API, worker, web, `@neotamia/elysia-auth`, NTScout (client OAuth et resource server),
  déploiement Compose sur un VPS
- Méthode : STRIDE ; une menace n'est `Mitigated` que si chacun de ses tests `SEC-*` est vert sur la
  branche (règle de 6.4 pour TM-01, 05, 07, 08 et 11, appliquée ici à toutes)

## Hypothèses et frontières

PostgreSQL est la source de vérité ; Redis ne porte que des compteurs de limites et un cache de 5 s,
reconstructibles. Le navigateur ne parle qu'à l'origine publique ; Caddy termine TLS et route
`/api/*` et `/.well-known/*` vers l'API (`deploy/caddy/Caddyfile`). NTScout est un client public
(PKCE) dont le BFF garde les tokens côté serveur, et un resource server qui vérifie les tokens avec
`@neotamia/elysia-auth`. La compromission de l'hôte, du compte GitHub propriétaire ou d'un superutilisateur
PostgreSQL sort du périmètre applicatif.

```mermaid
flowchart LR
  U[Navigateur] -->|TLS| P[Caddy]
  N[BFF NTScout] -->|OAuth 2.1 / TLS| P
  R[Resource server NTScout] -->|JWKS, effective-policies / TLS| P
  P -->|edge| W[Nuxt]
  P -->|edge /api, /.well-known| A[API Elysia + Better Auth]
  A -->|data, interne| D[(PostgreSQL)]
  A -->|data, interne| C[(Redis)]
  K[Worker] -->|data| D
  K -->|egress, TLS| S[SMTP]
  G[GHCR] -->|digest| V[VPS]
  B[Sauvegardes chiffrées] <--> D
```

Entrées non fiables : requêtes HTTP, paramètres et requêtes signées OAuth, documents de policy,
en-têtes du client (jamais `X-Request-Id`, `X-Forwarded-*` seulement depuis le proxy), emails
entrants (aucun), artefacts téléchargés.

## Barème

Impact (1 à 4) × vraisemblance (1 à 4) : `Critical` 12 à 16, `Major` 8 à 11, `Moderate` 4 à 7.
Un finding Critical ou Major bloque la production tant qu'il n'est pas `Mitigated` ou accepté par le
propriétaire (une tâche planifiée ne vaut pas acceptation).

Propriétaire des risques : le propriétaire du projet NTAuth porte tous les risques du registre et
accepte les risques résiduels ci-dessous (décisions des 2026-12-25 et 2026-12-26, consignées dans
`docs/v2/integration.md` et `docs/v2/mise-en-production.md`).

## Registre

| ID    | STRIDE                 | Menace                                                                                    |       Score | Mitigation et preuves (tests verts)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | État      |
| ----- | ---------------------- | ----------------------------------------------------------------------------------------- | ----------: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| TM-01 | Spoofing               | Force brute ou credential stuffing sur la connexion, la récupération, les codes TOTP      | 12 Critical | limites Redis par sujet haché et par IP, verrou de connexion par compte, repli mémoire si Redis tombe, verrou TOTP au 5e échec, anti-rejeu du pas TOTP, audit `rate_limit.locked`, `mfa.locked` : SEC-03, SEC-04, SEC-09, SEC-25, SEC-28, SEC-32 ; une seule orthographe de chemin routée et limitée (V2-01), sujet de session lu comme Better Auth et plafond par IP (V2-09), body au-delà de 16 Kio refusé sur les routes à sujet dans le body (V2-08), refus d'un compte inactif au coût d'un hachage (V2-05)                                                                                                     | Mitigated |
| TM-02 | Spoofing               | Vol ou rejeu d'un code, d'un refresh token ou d'une requête signée                        |     8 Major | PKCE S256 seul, code 5 min usage unique (rejeu : tokens émis révoqués), refresh 30 j avec rotation et révocation de famille au rejeu, redirect URI exacte, `iss` dans la réponse, `oauth_query` HMAC 10 min : SEC-13, SEC-21, SEC-22, E2E P7 (rejeu de code et de refresh) ; une rotation de refresh qui chevauche une révocation de l'utilisateur ou la désactivation du client abandonne ce qu'elle a émis (V2-04, V2-12, banc déterministe), `client_id` du body lié au client Basic (V2-06), userinfo exige un `Bearer` bien formé (V2-13)                                                                       | Mitigated |
| TM-03 | Tampering              | Modification inter-tenant de membres, grants, groupes ou policies                         |     8 Major | gardes `requireOrgRole` (404 hors organisation), clés étrangères composites, verrous de ligne, owner distinct d'admin, dernier owner protégé : SEC-12, SEC-29 ; IAM d'une organisation suspendue en lecture seule pour ses admins, statut relu sous `FOR SHARE` dans la transaction (V2-07)                                                                                                                                                                                                                                                                                                                          | Mitigated |
| TM-04 | Tampering              | Altération ou suppression de l'audit par l'application                                    |     8 Major | triggers append-only, purge seulement avec `ntauth.audit_purge`, audit dans la transaction métier : SEC-27 (immutabilité), SEC-20                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Mitigated |
| TM-05 | Repudiation            | Action sensible impossible à attribuer ou à corréler                                      |  6 Moderate | request ID serveur (jamais celui du client) dans logs, problèmes et audit ; audit des mutations, des refus (`authorization.denied` pour les gardes), des connexions et verrous : SEC-06, SEC-27 ; matrice générée depuis le registre : chaque mutation de `/api/v1` produit un événement `success`, chaque refus de garde un `denied` (NTAUTH-126) ; un NUL ou un surrogate isolé fourni par le client ne fait plus perdre un événement (V2-14) ; déconnexion et révocations de session Better Auth (hors registre) auditées par leurs hooks, testées dans `identity/session-audit.integration.test.ts` (NTAUTH-129) | Mitigated |
| TM-06 | Information disclosure | Token, secret, mot de passe ou email en clair dans les logs, l'audit, l'outbox ou un dump |     8 Major | logger expurgé, champs nommés, métadonnées d'audit en liste blanche, payload d'outbox chiffré et effacé en fin de vie, aucun token utilisable en base : SEC-11, SEC-18, SEC-27, SEC-31 (capture des logs de P7 et de P3, API et worker, NTAUTH-127)                                                                                                                                                                                                                                                                                                                                                                  | Mitigated |
| TM-07 | Information disclosure | CSRF, CORS, CSP, cookie ou en-tête de proxy forgé                                         | 12 Critical | Origin et JSON exigés sur `/api/v1`, aucune mutation en Bearer, cookies `__Secure-` HttpOnly SameSite=Lax sans cache, CSP à nonce sans `unsafe-inline`, `X-Forwarded-For` seulement depuis le proxy, proxy versionné : SEC-07 (dont formulaire d'une autre origine en E2E), SEC-23, SEC-30 (E2E, build de production), SEC-32, SEC-33 (smoke de production)                                                                                                                                                                                                                                                          | Mitigated |
| TM-08 | Denial of service      | Saturation par requêtes coûteuses ou motifs adverses                                      |     9 Major | glob linéaire sans RegExp, limites par sujet réel (pas par client), chemin chaud à 1 requête SQL avec cache Redis, budgets mémoire et CPU des conteneurs, test de charge : SEC-05, SEC-09, SEC-14, SEC-16 (local, `docs/operations/evidence/2026-12-25-load-local.md`). Condition de mise en production : la même mesure en staging (8.3) ; bodies bornés avant le rate limiter (1 Mio Caddy et Bun, 16 à 256 Kio par route, proxy Nitro en streaming, V2-NV1), séries de métriques étiquetées par route enregistrée (V2-16)                                                                                         | Mitigated |
| TM-09 | Denial of service      | Panne Redis ou PostgreSQL qui accorde un droit ou bloque durablement                      |     8 Major | repli mémoire des limites, policies lues dans PostgreSQL, `/ready` 503, reconnexion sans redémarrage, rien n'est accordé sur erreur : SEC-28 (`bun run test:chaos` avec `docker restart`)                                                                                                                                                                                                                                                                                                                                                                                                                            | Mitigated |
| TM-10 | Elevation of privilege | Confusion rôle plateforme et rôle d'organisation, admin sans second facteur               |     8 Major | tables et gardes distinctes, élévation MFA de 10 min par session sur toute route PA (lectures comprises), table des routes PA générée : SEC-26, SEC-12 ; le dernier platform admin actif tient sous suspensions croisées concurrentes (V2-15)                                                                                                                                                                                                                                                                                                                                                                        | Mitigated |
| TM-11 | Elevation of privilege | JWT accepté pour un autre issuer, audience, organisation ou service                       | 12 Critical | issuer fixe (`AUTH_BASE_URL`), ES256, `typ: at+jwt`, ensemble de claims fermé, audience et service contrôlés, session active (ou, avec `offline_access`, famille de refresh vivante) et `jti` non révoqué vérifiés à chaque appel, consentement exigé à chaque échange et refresh d'un client qui le demande (NTAUTH-138), `baseUrl` et `issuer` séparés dans le plugin : SEC-01, SEC-02, SEC-14, SEC-19, SEC-21, SEC-24                                                                                                                                                                                             | Mitigated |
| TM-12 | Tampering              | Dépendance ou image compromise                                                            | 12 Critical | versions exactes au catalogue, Better Auth épinglé hors Renovate, actions et images par digest, images non-root en lecture seule, scan du workflow `security.yaml`, SBOM SPDX et provenance attachés, images signées par cosign keyless et SBOM attesté (`oci.yaml`), packages npm avec provenance et même tarball sur les deux registres (`npm-release.yaml`). Réserve : workflows pas encore exécutés, vérification au déploiement                                                                                                                                                                                 | Partiel   |
| TM-13 | Information disclosure | Secret dans une image, la Compose ou les variables d'environnement                        | 12 Critical | secrets en fichiers Docker (`*_FILE`), aucune valeur par défaut, démarrage refusé avec `BETTER_AUTH_SECRET`, `.env` jamais versionné : SEC-15, smoke de production                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Mitigated |
| TM-14 | Tampering              | Migration concurrente, dérive du schéma ou retour arrière destructif                      |     8 Major | verrou consultatif, migrations rétrocompatibles, snapshots Drizzle et job `schema-drift`, `down.sql` relu : SEC-10                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Mitigated |
| TM-15 | Denial of service      | Sauvegarde inutilisable lors d'un incident                                                | 12 Critical | dumps chiffrés, empreinte, restauration validée dans une base séparée (`deploy/scripts/`, `docs/operations/backups.md`), timer systemd quotidien, alerte `NTAuthBackupMissing` testée par promtool, exercice chronométré du 2026-12-25 (`docs/operations/evidence/`, perte du volume, RTO 12 à 23 s). Réserve : exercice à refaire en staging                                                                                                                                                                                                                                                                        | Partiel   |
| TM-16 | Spoofing               | Lien d'invitation ou de récupération détourné                                             |     8 Major | token de 32 octets, SHA-256 seul en base, fragment d'URL, usage unique, 72 h et 30 min, erreur uniforme, limites par hash de token : SEC-25, SEC-11, E2E P3 et P4 (vrai worker, vrai SMTP) ; SMTP : STARTTLS obligatoire ou TLS implicite, clair refusé en production (V2-02) ; noms d'affichage sur une ligne (V2-10)                                                                                                                                                                                                                                                                                               | Mitigated |
| TM-17 | Elevation of privilege | Ré-enrôlement MFA avec un mot de passe volé (F3)                                          | 12 Critical | ré-enrôlement sous élévation de l'ancien facteur, secret en attente, reset par un autre PA ou par la CLI opérateur : SEC-03                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Mitigated |
| TM-18 | Tampering              | Montée de version de Better Auth qui change un format interne en silence (F13)            |     8 Major | accès aux internes isolés dans `better-auth-internals.ts`, tests de contrat des formats et du journal des hooks : SEC-13                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Mitigated |
| TM-19 | Spoofing               | Clé de signature compromise ou indéchiffrable après une rotation de secret                | 12 Critical | clés ES256 chiffrées, première clé au bootstrap, rotation d'urgence auditée, ancienne clé publiée 24 h, démarrage refusé si une clé est indéchiffrable : SEC-15, SEC-35, P9. rotation de `BETTER_AUTH_SECRETS` enregistrée par `auth:secret-rotated` (audit `auth.secret.rotated`, sessions supprimées en urgence, familles offline sur option : NTAUTH-128) ; rotation d'urgence : clés précédentes retirées sur-le-champ du JWKS et du vérificateur (V2-03)                                                                                                                                                        | Mitigated |

## Invariants démontrés par des tests

- inscription publique, enregistrement dynamique, introspection et `client_credentials` désactivés ;
  tout chemin `/api/auth` hors liste blanche répond `404` (SEC-17) ;
- une seule fabrique RFC 9457, `requestId` égal à `x-request-id` (SEC-18) ;
- parcours NTScout complet en navigateur, desktop et mobile, avec le RP de test et le resource server
  (SEC-08), aussi joué sur la stack Nook en HTTPS sur les domaines locaux réels ;
- révocation d'un grant visible par le resource server en moins de 5 s + une recharge (P7 étape 10) ;
- correctifs de l'audit de sécurité final (V2-01 à V2-17, V2-NV1) : chacun a son test de non-régression,
  listé dans `docs/v2/integration.md` (section 6) ; les courses V2-04, V2-12 et V2-15 sont rejouées de
  façon déterministe (trigger de test tenu par un verrou consultatif) ;
- un `Deny` dont la condition ne peut pas être décidée (contexte absent) s'applique, un `Allow` jamais
  (spec 1.3, V2-17).

## Risques résiduels

Les réserves des lignes `Partiel` et `Planned` sont reprises comme tickets dans
`docs/v2/integration.md`. Aucune n'est Critical sans compensation : TM-12 et TM-15 relèvent de
l'exploitation (signature d'images, exercice de restauration). La rotation de `BETTER_AUTH_SECRETS`
(TM-19) est enregistrée par `bun run auth:secret-rotated` (`docs/operations/secret-rotation.md`).
La revue de sécurité finale (6.4) a eu lieu le 2026-12-25 sur `06879a0`
(`.pocs/ntauth-v2-security-audit-2026-12-25.md`) ; ses constats sont corrigés. Un client désactivé
puis réactivé ne fait revivre aucun access token émis avant la désactivation
(`oauth_client.tokens_valid_after`, NTAUTH-140), au cache de policies du resource server près (5 s
par défaut, 30 s au plus). Restent, mineurs : la suspension d'une organisation entière s'appuie sur les
contrôles de statut du refresh et des claims plutôt que sur la génération de révocation (V2-04) ; le
cache JWKS d'un resource server garde une clé retirée en urgence jusqu'à 10 minutes, mais
`effective-policies` refuse ses tokens (V2-03).

Révocation du consentement par l'utilisateur (NTAUTH-138) : depuis la décision `offline_access`
(30 jours glissants qui survivent à la déconnexion), l'utilisateur coupe lui-même l'accès d'une
application depuis « Applications connectées », sans administrateur : consentement supprimé,
familles de refresh supprimées, access tokens révoqués par `jti` dans la même transaction, génération
V2-04 relevée d'abord (courses rejouées dans `consent-race.integration.test.ts`). Limites mineures :
les `jti` des access tokens JWT sont indexés dans Redis par (utilisateur, client, organisation) ; si
Redis est indisponible pendant la révocation, ces tokens vivent jusqu'à leur expiration (15 minutes
au plus), comme pour le rejeu de code. Un client `skip_consent` n'a pas de consentement en base et
n'est donc ni listé ni révocable par l'utilisateur (aucun aujourd'hui).

Exception à SEC-11, décidée par le propriétaire (NTAUTH-144, TM-06) : un job email garde en clair un
indice du destinataire, `jobs.recipient_hint` (initiale de la partie locale et domaine,
`a•••@example.com`), après l'effacement de son payload chiffré, pour que les platform admins
diagnostiquent un envoi en échec. L'adresse complète n'est jamais stockée en clair : la contrainte
`jobs_recipient_hint_check` refuse toute autre forme. L'indice n'est lu que par
`GET /api/v1/email-jobs` (platform admin élevé) et disparaît avec le job à la purge de rétention
(`JOB_RETENTION_DAYS`, 30 jours). Un dump en contient donc pour les jobs des 30 derniers jours.
Traitement décrit dans [`docs/operations/traitements.md`](../operations/traitements.md).

## Déclencheurs de nouvelle revue

Changement de version de Better Auth, d'algorithme ou de durée de token ; nouveau rôle privilégié ou
nouvelle méthode d'authentification ; nouvelle frontière réseau ou nouveau fournisseur ; incident de
sécurité ou restauration réelle ; au minimum une fois par an.
