# Lot L3 : IAM et policies

Ce document décrit ce que livre le lot L3 (spec 6.3), ses décisions et ses écarts. Les règles
générales sont dans [README.md](./README.md).

## Livré

- Interfaces gelées (spec 6.5), signatures inchangées :
  - `hasActiveServiceGrant(db, { userId, organizationId, service })` : vrai seulement si le grant,
    le service, le membership, l'organisation et l'utilisateur sont tous actifs, lus en une requête.
    Plus strict que la seule ligne de grant : un appelant qui oublie une vérification n'émet jamais
    de token pour un membre suspendu.
  - `revokeMemberIamState(tx, orgId, userId, options?)` : révoque les grants, détache les
    attachments utilisateur et retire des groupes, dans la transaction de l'appelant. Paramètre
    `options.actorUserId` ajouté (facultatif, voir écarts).
  - `IamInvalidation` : `createIamInvalidation(redis, options?)` dans `apps/api/src/iam/cache.ts`.
- Dépôts `@neotamia/ntauth-database/repositories/iam` : services et catalogue, grants, groupes,
  policies versionnées, attachments, résolution des policies effectives, vue administrateur.
- Routes `/api/v1` de 1.5 pour L3, avec `params`, `query`, `body`, `response` et `routeAccess`.
- Contrats additifs dans `packages/contracts/src/iam.ts` (à signaler à L6) : pages
  (`ServicePageSchema`, `CatalogPageSchema`, `ServiceGrantPageSchema`, `GroupPageSchema`,
  `GroupMemberPageSchema`, `PolicyPageSchema`, `PolicyVersionPageSchema`, `AttachmentPageSchema`),
  `GroupMemberSchema`, `EffectivePolicySourceSchema`, `MemberEffectivePoliciesSchema` et
  `MemberEffectivePoliciesParamsSchema`. `EffectivePoliciesSchema` est inchangé (parité L5).
- Actions d'audit : clés `idempotent`, `errorCode`, `detachedPolicies`, `removedMembers`,
  `targetUserId`, `groupId`, `role` ajoutées aux listes blanches.

## Policies effectives et cache

- Résolution en une seule requête SQL (`resolveEffectivePoliciesWithSources`) : une instruction lit
  un seul instantané, ce qui donne la cohérence de la transaction `REPEATABLE READ` de la v1 sans ses
  allers-retours. Ordre des vérifications repris de la v1 ; policies dédupliquées, triées par nom
  puis ID en ordre de points de code (indépendant de la collation).
- ETag fort : SHA-256 du JSON canonique de tout le corps (policies, statements,
  `conditionContext`). Même représentation, même ETag ; tout changement visible en produit un
  nouveau. `If-None-Match` fort, faible, liste ou `*` : `304`. `Cache-Control: private, no-cache`.
- Cache Redis à générations, TTL 5 s (comme la v1) :
  `ntauth:iam:gen:org:{org}` (invalidations `group` et `member`),
  `ntauth:iam:gen:scope:{org}:{service}` (invalidations `scope` et `policy`) et
  `ntauth:iam:eff:{org}:{service}:{user}:{genOrg}:{genScope}`. Lecture des deux générations et de
  l'entrée en un seul `EVAL`, invalidation par un script Lua idempotent par événement.
- Une invalidation `member` invalide toute l'organisation (surinvalidation volontaire : une seule
  clé, et L2 peut l'utiliser pour une suspension d'organisation).
- Redis en panne, lent (250 ms) ou incohérent : lecture PostgreSQL, rien n'est réécrit, métrique
  `ntauth_iam_cache_degraded` et log `iam.cache.degraded`. Jamais de droit accordé sur erreur.
- Les routes publient l'invalidation après le commit. Publiée dans la transaction, une lecture
  concurrente pourrait mettre en cache l'état d'avant le commit sous la nouvelle génération. Une
  publication échouée est réessayée 3 fois puis journalisée (`iam.invalidation.failed`) ; le TTL
  borne alors l'obsolescence à 5 s. `invalidate` ne lève jamais d'erreur.
- Bearer : le token doit viser l'audience du service (`audienceForService`), son organisation et
  son service doivent égaler la requête (`403 FORBIDDEN` sinon, comme l'attend `elysia-auth`).
  Un en-tête `Authorization` impose le chemin Bearer, sans repli sur le cookie.
  `WWW-Authenticate` RFC 6750 sur les refus.
- Sujet sans accès (membership, utilisateur, organisation ou service inactif) : `403` en Bearer,
  `404` en session (aucune information sur une organisation dont on n'est pas membre). Membre actif
  sans grant : `200` avec des listes vides.

## Autorisations

- `Org:admin` via `requireOrgRole(..., "admin")` ; ressources désignées par ID (grant, groupe,
  policy, attachment) : session exigée, puis recherche de l'organisation (`404` si inconnue), puis
  contrôle du rôle (`404` hors organisation, `403` pour un `member`).
- Lectures unitaires (NTAUTH-132) : `GET /groups/:groupId` suit la liste des groupes (`Org:admin`,
  `404` pour un groupe inconnu comme pour un groupe d'une autre organisation, `403` pour un
  `member`) ; `GET /services/:serviceKey` suit `GET /services` (toute session, `404` si inconnu).
- `PATCH /services/:serviceKey` : le propriétaire renomme ; `ownerUserId` et `status` sont réservés
  au platform admin élevé, même s'il est aussi propriétaire (la désactivation coupe toutes les
  organisations).
- `POST /policies/validate` n'a pas d'organisation en paramètre : owner ou admin d'au moins une
  organisation active, ou platform admin élevé.
- Chaque mutation écrit un événement `success` dans sa transaction ; chaque refus d'autorisation
  d'un utilisateur authentifié écrit un événement `denied` (même action, `errorCode`), hors
  transaction et sans jamais transformer un `403` en `500`.

## Écarts et choix (option la plus sûre)

1. `revokeMemberIamState` : le schéma exige `revoked_by_user_id` et `detached_by_user_id`, absents
   de la signature gelée. Ajout d'un 4e paramètre facultatif `{ actorUserId, now }` ; sans lui, le
   membre retiré est enregistré comme auteur. **L2 doit passer l'administrateur qui agit.**
2. `createIamInvalidation(redis, options?)` : `runtime.ts` (gelé) ne passe que Redis ; les échecs
   partent dans un logger par défaut. **À la fusion, l'intégrateur passe `{ logger }`** du runtime.
3. Un grant révoqué est terminal : `PATCH` répond `422 VALIDATION_ERROR` (issue `body:/status`,
   code `revoked`), faute de code `409` adapté dans le catalogue gelé.
4. Catalogue : identifiant hors du service ou mal formé, `422 VALIDATION_ERROR` sur
   `body:/identifier` ; service inactif ou inconnu, `404`.
5. Supprimer un groupe supprime ses lignes d'attachment (actives et détachées) : la clé étrangère
   composite restreint la suppression. L'historique reste dans l'audit ; un seul événement
   `iam.group.deleted` avec les compteurs.
6. Un rollback revalide le document cible contre le catalogue actif (échec fermé si une entrée a été
   désactivée depuis).
7. `POST /policies/validate` n'est pas audité (aucune écriture), marqué `x-ntauth-audit: none` dans
   `detail` pour le test généré de SEC-27.
8. Les renommages d'utilisateur (L1) changent `conditionContext` : sans invalidation, visibles au
   plus tard après le TTL de 5 s. L1 peut publier `{ kind: "member" }` pour chaque organisation.
9. Avertissement de build connu (`Duplicate identifier 'OrganizationRole'` dans les `.aot.ts`) :
   présent sans les routes de L3, il vient des deux exports `OrganizationRole` (contrats et
   schéma) ; sans effet sur les types publiés.

## Tests

- `apps/api/tests/integration/iam/` : P6, policies effectives (Bearer, session, vue admin, ETag,
  `304`, refus de P7), invalidations (SEC-19 côté API), SEC-14 (0 requête SQL sur un hit, 1 sur un
  miss avec le vérificateur de test), SEC-28 (Redis injoignable), SEC-29 (matrice des routes L3 :
  `404` pour l'owner d'une autre organisation, `403` pour un `member`, rien ne change), SEC-26 et
  SEC-27 pour les routes L3, concurrence (grants, versions de policy).
- `packages/database/tests/integration/iam.integration.test.ts` : interfaces gelées et résolveur.
- `packages/permissions/tests/unit/properties.test.ts` : propriétés de l'évaluateur. SEC-05 (glob
  linéaire) était déjà livré par le socle.

## Reste à faire (fusion, 6.4)

- Brancher le vérificateur réel de L4 : SEC-14 compte alors 1 requête SQL de plus.
- SEC-19 de bout en bout avec `elysia-auth` (L5) et SEC-28 avec `docker restart` de Redis.
- Passer le logger du runtime à `createIamInvalidation` ; L2 appelle `revokeMemberIamState` avec
  `actorUserId` puis publie `{ kind: "member" }` après son commit.
