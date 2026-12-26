# Demandes de changement du schéma

Le schéma (`packages/database/src/schema/**`) et les migrations appartiennent à l'intégrateur
(spec 6.1). Un lot qui a besoin d'une table, d'une colonne, d'un index ou d'une contrainte ajoute
une entrée ci-dessous dans sa PR, sans toucher au schéma. L'intégrateur regroupe les demandes,
publie une migration à la fois sur `rewrite/v2` (avec `down.sql`), puis les lots rebasent.

Une demande doit rester compatible avec la version précédente de l'application (CODING_STANDARDS).

| Date       | Lot                                   | Table                     | Changement                                                                     | Raison                                                                                                                                                      | Statut                                            |
| ---------- | ------------------------------------- | ------------------------- | ------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| 2026-12-25 | L4 (décision du propriétaire)         | `oauth_token_revocations` | `session_id` nullable                                                          | révoquer par `jti` un access token sans `sid` (refresh `offline_access` après la fin de la session)                                                         | fait : `20261225104631_offline_revocations`       |
| 2026-12-25 | audit v2 (V2-04)                      | `user`                    | `auth_generation integer not null default 0`                                   | génération de révocation : une rotation de refresh en vol revérifie qu'aucune révocation de l'utilisateur ne l'a chevauchée                                 | fait : `20261225133956_auth_generation`           |
| 2026-12-25 | NTAUTH-140 (T15)                      | `oauth_client`            | `tokens_valid_after timestamptz` nullable                                      | posée à chaque désactivation : le vérificateur refuse un access token d'`iat` antérieur, même après la réactivation du client                               | fait : `20261225173440_client_tokens_valid_after` |
| 2026-12-26 | NTAUTH-144 (décision du propriétaire) | `jobs`                    | `recipient_hint varchar(320)` nullable, contrainte `jobs_recipient_hint_check` | destinataire masqué d'un job email (initiale et domaine) gardé après l'effacement du payload chiffré, pour le diagnostic des échecs par les platform admins | fait : `20261226111648_job_recipient_hint`        |
