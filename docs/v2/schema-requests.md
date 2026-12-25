# Demandes de changement du schéma

Le schéma (`packages/database/src/schema/**`) et les migrations appartiennent à l'intégrateur
(spec 6.1). Un lot qui a besoin d'une table, d'une colonne, d'un index ou d'une contrainte ajoute
une entrée ci-dessous dans sa PR, sans toucher au schéma. L'intégrateur regroupe les demandes,
publie une migration à la fois sur `rewrite/v2` (avec `down.sql`), puis les lots rebasent.

Une demande doit rester compatible avec la version précédente de l'application (CODING_STANDARDS).

| Date       | Lot                           | Table                     | Changement            | Raison                                                                                              | Statut                                      |
| ---------- | ----------------------------- | ------------------------- | --------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| 2026-12-25 | L4 (décision du propriétaire) | `oauth_token_revocations` | `session_id` nullable | révoquer par `jti` un access token sans `sid` (refresh `offline_access` après la fin de la session) | fait : `20261225104631_offline_revocations` |
