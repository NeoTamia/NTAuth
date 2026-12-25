# Lot L1 : identité, MFA, rate limiting

Ce document décrit ce que livre le lot L1 sur le socle `v2-socle`, les choix faits là où la spec
laisse de la latitude et ce qui reste à l'intégrateur. Source de vérité : `ntauth-v2-spec.md`
(6.3 L1, 1.4 P1, P2, P4, 1.5, SEC-03, SEC-04, SEC-09, SEC-25, SEC-26, SEC-28, SEC-32).

## 1. Livré

| Élément                                                                                                                   | Fichier                                           |
| ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `GET`, `PATCH /api/v1/me`                                                                                                 | `apps/api/src/routes/identity/me.ts`              |
| `POST /api/v1/password/{forgot,reset,change}`                                                                             | `apps/api/src/routes/identity/passwords.ts`       |
| `GET /api/v1/mfa/status`, `POST /api/v1/mfa/{enrollment,enrollment/verify,challenge}`, `DELETE /api/v1/users/:userId/mfa` | `apps/api/src/routes/identity/mfa.ts`             |
| Règles de rate limit de toutes les routes (OAuth et invitations comprises)                                                | `apps/api/src/security/rate-limit/rules.ts`       |
| TOTP RFC 6238, enrôlement, `elevateSession`, reset, mots de passe, `/me`                                                  | `packages/database/src/repositories/identity/**`  |
| `bootstrapPlatformAdmin`                                                                                                  | `packages/database/src/bootstrap-admin.ts`        |
| CLI opérateur de reset MFA                                                                                                | `packages/database/src/reset-mfa-cli.ts`          |
| Actions d'audit et listes blanches                                                                                        | `packages/database/src/audit-actions/identity.ts` |
| Contrat (ajout : `MfaResetParamsSchema`, type `MfaElevation`)                                                             | `packages/contracts/src/identity.ts`              |

Tests : `apps/api/tests/integration/identity/**`, `packages/database/tests/unit/totp.test.ts`,
`packages/database/tests/integration/identity.integration.test.ts`.

## 2. Comportement MFA

- Secret de 160 bits (32 caractères base32), chiffré avec le trousseau `totp`
  (`DATA_ENCRYPTION_KEYS`, SEC-15), jamais renvoyé après `POST /mfa/enrollment`.
- Code accepté pour le pas courant ou le précédent, et seulement s'il est strictement supérieur à
  `last_used_counter` : un code sert une seule fois, toutes sessions confondues. Toutes les
  opérations MFA d'un utilisateur prennent `select ... for update` sur sa ligne `mfa_enrollments`.
- Les refus qui doivent survivre (compteur d'échecs, verrou, audit `denied`) sont **retournés** par
  le dépôt, pas levés : une exception annulerait la transaction et donc le compteur. La route
  transforme le refus en problème après le commit.
- Verrou : au 5e échec (challenge ou vérification d'enrôlement), `locked_until = now + 15 min`,
  réponse `429 MFA_LOCKED` avec `Retry-After` et `retryAfterSeconds`. Pendant le verrou, aucun code
  n'est évalué. Un succès remet `failed_attempts` à 0.
- Ré-enrôlement (SEC-03) : si un enrôlement vérifié existe, l'élévation de la session est vérifiée
  **avant** le mot de passe (une session volée n'obtient pas d'oracle sur le mot de passe). Le nouveau
  secret va dans `pending_*` (10 min) ; l'ancien reste seul valable jusqu'à la confirmation.
- Confirmation : échange des secrets, `last_used_counter` au pas confirmé, échecs et verrou remis à
  zéro, élévations des autres sessions effacées, email `email.mfa_changed`, audit
  `mfa.enrollment.verified` (`replaced`, `clearedElevations`).
- Date d'enrôlement (NTAUTH-132) : `GET /mfa/status` et `GET /me` (`mfa.enrolledAt`) donnent
  `mfa_enrollments.verified_at`, `null` sans enrôlement vérifié (un enrôlement en attente n'en est
  pas un). Un remplacement d'appareil la déplace à sa confirmation.
- `DELETE /users/:userId/mfa` : PA élevé, jamais sur soi (`403 SELF_MODIFICATION_FORBIDDEN`),
  utilisateur inconnu `404`, idempotent (`204` et audit même sans enrôlement, email
  `email.mfa_reset` seulement si un enrôlement existait).
- CLI : `bun --env-file=.env packages/database/src/reset-mfa-cli.ts --email <email>` (ou
  `--user-id`), lit `DATABASE_URL[_FILE]` et `DATA_ENCRYPTION_KEYS[_FILE]`, audit `mfa.reset` avec
  acteur `system` et `via: "cli"`.

## 3. Rate limiting

Toutes les règles sont surchargeables par `RATE_LIMIT_<ID>=<limite>/<secondes>`. Aucun sujet ne
lit `client_id` (F9). Un corps sans sujet exploitable compte quand même, dans un seau « none » par
IP, pour qu'un corps malformé ne contourne pas une limite.

| ID                                                             | Route                                                                                               | Sujet                     | Défaut                |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------- | --------------------- |
| `auth_sign_in`                                                 | `POST /api/auth/sign-in/email`                                                                      | email + IP                | 10 / 60 s             |
| `auth_sign_in_lockout`                                         | idem                                                                                                | email + IP                | 20 / 15 min           |
| `auth_sign_in_ip`                                              | idem                                                                                                | IP                        | 60 / 60 s             |
| `password_forgot`, `password_forgot_ip`                        | `POST /api/v1/password/forgot`                                                                      | email ; IP                | 5 ; 20 / 15 min       |
| `password_reset`, `password_reset_ip`                          | `POST /api/v1/password/reset`                                                                       | token ; IP                | 5 ; 20 / 15 min       |
| `password_change`                                              | `POST /api/v1/password/change`                                                                      | cookie de session         | 10 / 15 min           |
| `mfa_code_ip`                                                  | `POST /api/v1/mfa/challenge`, `/mfa/enrollment/verify`                                              | IP                        | 30 / 60 s             |
| `mfa_enrollment`                                               | `POST /api/v1/mfa/enrollment`                                                                       | cookie de session         | 10 / 15 min           |
| `invitation_preview`, `invitation_accept`                      | `POST /api/v1/invitations/{preview,accept}`                                                         | token                     | 20 ; 5 / 15 min       |
| `invitation_ip`                                                | les deux                                                                                            | IP                        | 30 / 5 min            |
| `oauth_authorize_ip`                                           | `GET /api/auth/oauth2/authorize`                                                                    | IP                        | 60 / 60 s             |
| `oauth_token`                                                  | `POST /api/auth/oauth2/token`                                                                       | `refresh_token` ou `code` | 10 / 60 s             |
| `oauth_token_ip`                                               | idem                                                                                                | IP                        | 600 / 60 s            |
| `oauth_interaction_ip`                                         | `oauth2/consent`, `oauth2/continue`, `/api/v1/oauth/{authorization-context,organization-selection}` | IP                        | 120 / 60 s            |
| `oauth_revoke_ip`, `oauth_userinfo_ip`, `oauth_end_session_ip` | cycle de vie OAuth                                                                                  | IP                        | 600 ; 600 ; 60 / 60 s |
| `oauth_consents_ip`                                            | `GET /api/v1/me/oauth-consents`, `DELETE /api/v1/me/oauth-consents/:consentId` (NTAUTH-138)         | IP                        | 120 / 60 s            |

`GET /api/v1/iam/effective-policies` n'a volontairement aucune règle : c'est le chemin chaud de
NTScout, appelé depuis une seule IP (BFF) pour tous ses utilisateurs.

## 4. Choix faits là où la spec est ambiguë (option la plus sûre)

1. Un code rejoué (pas déjà consommé) compte comme un échec : la spec dit « chaque échec » et
   compter ne réduit jamais la protection. Conséquence assumée : 20 requêtes parallèles avec le même
   code donnent une élévation, puis le verrou.
2. Après l'expiration d'un verrou, `failed_attempts` reste à 5 : chaque nouvel échec relance un
   verrou de 15 min (un essai par verrou, pas un nouveau lot de cinq). Seul un succès remet à zéro.
3. La confirmation d'enrôlement élève la session qui confirme (l'utilisateur vient de prouver le
   nouveau facteur ; sinon il devrait attendre le pas TOTP suivant pour le challenge).
4. `email.mfa_changed` part aussi au premier enrôlement : il signale un enrôlement par un tiers
   qui aurait le mot de passe d'un admin pas encore enrôlé (variante de F3 qu'aucun contrôle
   technique ne peut bloquer sans facteur préalable).
5. `POST /password/forgot` répond `204` sans corps dans tous les cas (Elysia remplit un corps
   `202` vide avec « Accepted »), en au moins 400 ms, et absorbe toute erreur interne (journalisée
   sans détail) pour ne jamais révéler l'existence d'un compte.
6. Reset et changement de mot de passe révoquent aussi les refresh tokens OAuth de l'utilisateur
   (sauf ceux de la session courante pour un changement) : supprimer une session ne fait que mettre
   `session_id` à null sur ses refresh tokens.
7. `/me` liste les appartenances `active` et `suspended`, pas `removed`.
8. `elevateSession(tx, { userId, sessionId, code }, context)` : le troisième argument porte le
   trousseau, l'horloge et le request ID (la spec ne donne que les deux premiers).

## 5. Écarts et points pour l'intégrateur

- Le `package.json` racine est gelé : le script `db:reset-mfa` cité par SEC-03 est à ajouter
  (`bun --env-file=.env packages/database/src/reset-mfa-cli.ts`), et le fichier à copier dans l'image
  API si l'opérateur doit l'exécuter en production.
- La CLI `apps/api/src/cli/bootstrap-admin.ts` (socle) reste non interactive ; le mode interactif de
  P1 en dev est à faire par son propriétaire. Une identité existante avec le même email fait échouer
  le bootstrap (`BootstrapAdminConflictError`, « Bootstrap failed »).
- Les actions `auth.sign_in`, `auth.sign_out`, `session.revoked`, `sessions.revoked` et
  `rate_limit.locked` sont déclarées mais pas écrites : elles demandent des hooks dans
  `auth/better-auth.ts` et `app.ts` (gelés).
- Le limiteur gelé compte chaque requête, pas seulement les échecs : le « verrouillage » de sign-in
  est la règle `auth_sign_in_lockout` (20 essais en 15 min par email et IP).
- Elysia normalise les corps (`additionalProperties: false` retire les membres inconnus au lieu de
  répondre `422`) : un `PATCH /me` avec `email` ignore ce champ.
- `rewrite/v2` d47a238 (api-client) ne convertit en `Date` que les clés finissant par `At`. Or
  `MeSchema.mfa`, `MfaStatusSchema` et `MfaElevationSchema` déclarent `elevatedUntil` et
  `lockedUntil` en `DateTimeSchema` (noms de la spec 3.2) : après le merge, le web les recevra en
  chaîne alors que leur type dit `Date`. L1 ne les renomme pas (changement cassant pour L6, écart à
  la spec) ; correction proposée dans l'api-client : accepter aussi le suffixe `Until` dans
  `reviveTimestamps`. Ce sont les seuls champs de réponse concernés.
- SEC-26 : `platform-routes.integration.test.ts` génère la table depuis `app.routes` (détail
  `x-ntauth-access: "PA"`). Une route PA avec corps doit avoir une entrée dans `FIXTURES` de ce
  fichier : sans elle, le test échoue (`422` au lieu de `428`). À compléter à la fusion avec les
  routes PA de L2, L3 et L4.

## 6. Couverture SEC du lot

| Exigence                         | Tests                                                                                                                       |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| SEC-03 (a) à (e)                 | `mfa.integration.test.ts`, `identity.integration.test.ts` (CLI)                                                             |
| SEC-04                           | `mfa.integration.test.ts`, `totp.test.ts`                                                                                   |
| SEC-09                           | `rate-limit-rules.integration.test.ts`                                                                                      |
| SEC-25 (partie reset)            | `passwords.integration.test.ts`                                                                                             |
| SEC-26                           | `platform-routes.integration.test.ts`                                                                                       |
| SEC-28 (rate limit, Redis coupé) | `rate-limit-rules.integration.test.ts`                                                                                      |
| SEC-32 (sign-in)                 | `rate-limit-rules.integration.test.ts`                                                                                      |
| P1, P2, P4                       | `bootstrap.integration.test.ts`, `identity.integration.test.ts`, `mfa.integration.test.ts`, `passwords.integration.test.ts` |
