# Migrations de production

NTAUTH-110 et NTAUTH-113. Les migrations sont dans `packages/database/migrations/<horodatage>_<nom>/`
(`migration.sql`, `down.sql`, `snapshot.json`) ; le déploiement passe par
`deploy/scripts/deploy.sh` ([`deploy/README.md`](../../deploy/README.md#mises-à-jour-et-retour-arrière)).

## Règles : expand, migrate, contract

- **Expand** : une migration ne fait qu'ajouter ce que la version précédente (N-1) ignore sans
  erreur : table, colonne nullable ou avec une valeur par défaut constante, index, contrainte que
  N-1 respecte déjà. N-1 doit pouvoir tourner sur le schéma N : c'est ce qui rend possible le retour
  arrière par les digests, sans `down.sql`.
- **Migrate** : la version N écrit les deux formes si besoin ; les données se reprennent par lots
  dans le worker ou une commande opérateur, pas dans une migration qui tiendrait un verrou longtemps.
- **Contract** : supprimer ou rendre obligatoire l'ancien schéma seulement dans une release
  ultérieure, une fois que plus aucune version déployable ne le lit. Une même migration ne mélange
  jamais une suppression et la première version qui en dépend.
- Une migration publiée ne se modifie plus : le migrateur Drizzle repère les migrations appliquées
  **par leur nom** (`drizzle.__drizzle_migrations.name`) et ignore leur contenu. Corriger par une
  nouvelle migration.
- Pas de valeur par défaut volatile (`now()`, `gen_random_uuid()`) sur une colonne ajoutée à une
  table existante : PostgreSQL réécrirait la table. Une contrainte `CHECK` ou une clé étrangère sur
  une table volumineuse s'ajoute en `NOT VALID`, puis `VALIDATE CONSTRAINT` dans une migration
  suivante.
- `CREATE INDEX CONCURRENTLY` est impossible : toutes les migrations en attente s'appliquent dans
  **une seule transaction**. Un index sur une grosse table passe par une commande opérateur hors
  migration, puis une migration `CREATE INDEX IF NOT EXISTS` qui le trouve déjà là.

## Au démarrage de l'API

L'API applique les migrations en attente avant d'écouter (`apps/api/src/index.ts`,
`packages/database/src/migrations.ts`) :

1. une connexion dédiée prend le verrou consultatif de session `pg_advisory_lock(734812906)`, avec
   `lock_timeout = '60s'` : deux API qui démarrent ensemble migrent l'une après l'autre, la seconde
   ne trouve plus rien à faire ;
2. Drizzle compare les dossiers de l'image aux noms de `drizzle.__drizzle_migrations` et applique
   ceux qui manquent, dans l'ordre des noms, **en une transaction** avec leur inscription ;
3. une migration inconnue de l'image (base plus récente que le code) est ignorée : N-1 démarre sur
   le schéma N sans rien appliquer ni défaire (mesuré, voir la preuve plus bas) ;
4. la connexion se ferme, ce qui libère le verrou, même en cas d'échec.

Un échec (SQL invalide, verrou non obtenu en 60 s, contrainte violée par des données existantes)
annule toute la transaction : le schéma reste celui d'avant (mesuré : une colonne ajoutée par la
migration fautive disparaît avec elle). L'API journalise `startup.failed` avec le seul type
d'erreur (`DrizzleQueryError`) ; la requête et le message SQL se lisent dans `$compose logs postgres`.
Elle sort avec le code 1 sans jamais écouter, Docker la relance (`restart: unless-stopped`) et chaque
relance retente la migration. Son healthcheck `/ready` n'est jamais vert : `up --wait` échoue, un
worker ou un Nuxt à remplacer attend en vain une API saine, et `deploy.sh` affiche la commande de
retour arrière.

Le service est interrompu entre l'arrêt de l'ancienne API et la fin des migrations, ou jusqu'au
retour arrière en cas d'échec : Compose remplace le conteneur, sans bascule progressive. La durée
des migrations et l'attente d'un verrou (jusqu'aux 60 s de `lock_timeout`, par exemple si le worker
encore en place tient une ligne de `jobs`) comptent comme indisponibilité. Mesuré localement : un
déploiement réussi coûte environ 1 s ; une migration qui échoue fait échouer `deploy.sh` en 7 s, la
commande affichée rétablit la release précédente en 12 s, soit 8 s d'indisponibilité publique.

## Sauvegarde fraîche

`deploy.sh` prend une sauvegarde (`backup-postgres.sh`) avant chaque démarrage d'API sur une base
non vide, migration en attente ou non ; seul le premier déploiement, base vide, s'en passe. Elle est
**obligatoire**, et doit être vérifiée (empreinte, `restore-postgres.sh` dans une base isolée,
[`backups.md`](backups.md)) avant de continuer, quand :

- une migration transforme ou supprime des données, ou son `down.sql` est marqué non sûr ;
- un `down.sql` va être appliqué à la main ;
- une migration de la release n'a pas de fiche ci-dessous, ou sa fiche demande une durée
  supérieure à 10 s sur le volume de production.

Variables : `BACKUP_GPG_RECIPIENT` (obligatoire), `BACKUP_DIR` et `BACKUP_METRICS_FILE` comme pour le
timer quotidien (`deploy/systemd/backup.env.example`).

## Fiches des migrations

Durées mesurées le 2026-12-26 sur PostgreSQL 18.4 local, sur une base peuplée bien au-delà du
volume attendu (voir [la preuve](evidence/2026-12-26-deploy-rollback-local.md#durées-des-migrations)).
La première release de production (`0.1.0`) applique les six migrations d'un coup sur une base vide :
la compatibilité N-1 ne compte qu'à partir de la release suivante, et pour les déploiements de
staging faits entre deux commits.

### `20261224235824_init`

| Point         | Fiche                                                                                        |
| ------------- | -------------------------------------------------------------------------------------------- |
| Contenu       | 30 tables, 64 index, contraintes `CHECK` et clés étrangères du schéma initial                |
| Durée         | 62 ms sur base vide (les cinq premières : 0,1 s au démarrage de l'API) ; base vide seulement |
| Verrous       | aucun sur un objet existant (tout est créé)                                                  |
| Compatibilité | pas de N-1 : première version                                                                |
| `down.sql`    | **non sûr** : supprime toutes les tables, donc toutes les données ; jamais en production     |
| Sauvegarde    | sans objet au premier déploiement (base vide)                                                |

### `20261224235833_immutability_triggers`

| Point         | Fiche                                                                                                        |
| ------------- | ------------------------------------------------------------------------------------------------------------ |
| Contenu       | triggers SEC-27 : `audit_events` en ajout seul (purge de rétention exceptée), `iam_policy_versions` immuable |
| Durée         | 2 ms                                                                                                         |
| Verrous       | `SHARE ROW EXCLUSIVE` bref sur `audit_events` et `iam_policy_versions` (`CREATE TRIGGER`)                    |
| Compatibilité | livrée avec `init`, pas de N-1                                                                               |
| `down.sql`    | **non sûr pour la sécurité** : aucune donnée perdue, mais il retire les gardes SEC-27 ; jamais en production |
| Sauvegarde    | sans objet (livrée avec `init`)                                                                              |

### `20261225104631_offline_revocations`

| Point         | Fiche                                                                                                                                                                                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Contenu       | `oauth_token_revocations.session_id` devient nullable (révocation `jti` d'un access token rafraîchi par `offline_access` après la fin de sa session)                                                                                                                |
| Durée         | 1 ms pour 100 000 révocations : catalogue seul ; `down.sql` 9 ms                                                                                                                                                                                                    |
| Verrous       | `ACCESS EXCLUSIVE` bref sur `oauth_token_revocations`                                                                                                                                                                                                               |
| Compatibilité | N-1 compatible : il écrit toujours `session_id` et ne lit les révocations que par `jti`                                                                                                                                                                             |
| `down.sql`    | **non sûr** : supprime les révocations sans session, donc un access token révoqué redevient accepté jusqu'à son expiration (15 min au plus) ; `SET NOT NULL` parcourt la table sous `ACCESS EXCLUSIVE`. Si besoin, attendre 15 min après l'arrêt de l'API avant lui |
| Sauvegarde    | obligatoire avant le `down.sql` ; la sauvegarde standard suffit à la montée                                                                                                                                                                                         |

### `20261225133956_auth_generation`

| Point         | Fiche                                                                                                                                                                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Contenu       | `user.auth_generation integer not null default 0` (V2-04 : une révocation incrémente la génération, une rotation de refresh token en vol la compare)                                                                                             |
| Durée         | 1 ms pour 100 000 utilisateurs : valeur par défaut constante, sans réécriture                                                                                                                                                                    |
| Verrous       | `ACCESS EXCLUSIVE` bref sur `user`                                                                                                                                                                                                               |
| Compatibilité | N-1 compatible : il ne lit pas la colonne et ses insertions prennent la valeur par défaut. Pendant un retour à N-1, la protection V2-04 contre un refresh token émis pendant une révocation disparaît (comportement de N-1), elle revient avec N |
| `down.sql`    | sûr pour les données si aucune API N ne tourne : la colonne n'est qu'un compteur, remis à 0 à la remontée                                                                                                                                        |
| Sauvegarde    | la sauvegarde standard de `deploy.sh`                                                                                                                                                                                                            |

### `20261225173440_client_tokens_valid_after`

| Point         | Fiche                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Contenu       | `oauth_client.tokens_valid_after timestamptz` (NTAUTH-140), puis `= now()` pour les clients déjà désactivés                                                                                                                                                                                                                                                                                                             |
| Durée         | 5 ms pour 1 000 clients dont 333 désactivés : colonne nullable, `UPDATE` des seuls désactivés                                                                                                                                                                                                                                                                                                                           |
| Verrous       | `ACCESS EXCLUSIVE` bref sur `oauth_client`, verrous de ligne sur les clients désactivés                                                                                                                                                                                                                                                                                                                                 |
| Compatibilité | N-1 démarre et fonctionne, mais **ne pose pas la borne** : un client désactivé puis réactivé sous N-1 accepte à nouveau ses access tokens émis avant la désactivation (15 min au plus). Après un retour à N-1 qui a désactivé un client, revenir à N puis exécuter `update oauth_client set tokens_valid_after = now() where disabled is true and tokens_valid_after is null` (les réactivés se retrouvent par l'audit) |
| `down.sql`    | sûr pour les données (une borne perdue) ; réouvre NTAUTH-140 tant que N ne revient pas                                                                                                                                                                                                                                                                                                                                  |
| Sauvegarde    | la sauvegarde standard de `deploy.sh`                                                                                                                                                                                                                                                                                                                                                                                   |

### `20261226111648_job_recipient_hint`

| Point         | Fiche                                                                                                                                                                                                                                      |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Contenu       | `jobs.recipient_hint varchar(320)` nullable et sa contrainte `CHECK` de masquage (NTAUTH-144)                                                                                                                                              |
| Durée         | 13 ms pour 200 000 jobs ; 35 ms mesurées au démarrage de l'API (exercice local)                                                                                                                                                            |
| Verrous       | `ACCESS EXCLUSIVE` sur `jobs` pendant l'ajout de la colonne et la validation de la contrainte, qui **parcourt la table** (contrainte ajoutée sans `NOT VALID`). Acceptable : la table ne garde que `JOB_RETENTION_DAYS` (30 jours) de jobs |
| Compatibilité | N-1 compatible, **vérifié par l'exercice local** : N-1 n'écrit pas la colonne (`null` respecte la contrainte), son worker traite les jobs écrits par N ; l'administration de N-1 n'affiche simplement pas le destinataire masqué           |
| `down.sql`    | sûr : seules les indications de destinataire masqué (diagnostic) sont perdues                                                                                                                                                              |
| Sauvegarde    | la sauvegarde standard de `deploy.sh`                                                                                                                                                                                                      |

## Retour arrière

### Par les digests (le défaut)

Revenir à la release précédente ne défait aucune migration : grâce aux règles expand/contract, la
version N-1 tourne sur le schéma N (point 3 du démarrage). `deploy.sh` garde dans `deploy/releases/`
une copie datée (`0600`) de chaque `production.env` déployé et l'historique `deploy/releases/history`
(horodatage, fichier, résultat, digest de l'API, dernière migration). En cas d'échec il affiche la
commande, du type :

```sh
cp -- deploy/releases/production-<horodatage>.env deploy/production.env && CONFIRM_DEPLOY=yes deploy/scripts/deploy.sh
```

Le retour passe par les mêmes contrôles (préflight, signature des anciens digests, sauvegarde,
vérifications après déploiement). En urgence, sans préflight ni sauvegarde :
`docker compose --env-file deploy/releases/production-<horodatage>.env -f compose.production.yaml up -d --wait`,
puis remettre ce fichier en `deploy/production.env`.

| Retour depuis la release qui apporte | Par les digests | À faire en plus                                                            |
| ------------------------------------ | --------------- | -------------------------------------------------------------------------- |
| `init`, `immutability_triggers`      | sans objet      | première release : le retour arrière est l'arrêt de la stack               |
| `offline_revocations`                | oui             | rien                                                                       |
| `auth_generation`                    | oui             | rien ; la protection V2-04 revient avec N                                  |
| `client_tokens_valid_after`          | oui             | après le retour à N, borne des clients désactivés sous N-1 (voir la fiche) |
| `job_recipient_hint`                 | oui, mesuré     | rien ; les jobs créés sous N-1 n'ont pas de destinataire masqué            |

### Par `down.sql` (exceptionnel)

Seulement si le schéma N lui-même gêne N-1 (une règle expand/contract a été violée), sur décision
écrite, migration par migration, **de la plus récente à la plus ancienne**, et seulement pour des
fiches dont le `down.sql` est sûr :

```sh
compose="docker compose --env-file deploy/production.env -f compose.production.yaml"
$compose stop api worker web
BACKUP_GPG_RECIPIENT=<clé> deploy/scripts/backup-postgres.sh      # puis vérifier la sauvegarde
$compose exec -T postgres psql --username ntauth --dbname ntauth -v ON_ERROR_STOP=1 --single-transaction \
  < packages/database/migrations/<migration>/down.sql
# puis le retour par les digests, ci-dessus
```

Le `down.sql` retire aussi la ligne de `drizzle.__drizzle_migrations` : la version N la réappliquera
à son prochain démarrage. Les `down.sql` sont joués à chaque CI (SEC-10, montée, descente, remontée).

### Par restauration

Si une migration a abîmé des données : arrêter les écritures (`$compose stop api worker web`),
restaurer la sauvegarde prise par `deploy.sh` dans une base isolée, la valider, puis basculer
([`backups.md`](backups.md)). Ne jamais supprimer le volume `postgres-data` pour simuler un retour
arrière.

## Prochaines migrations

Une pull request qui ajoute une migration ajoute **sa fiche dans ce document** (contenu, durée
mesurée sur un volume représentatif, verrous, compatibilité N-1, `down.sql` sûr ou non, sauvegarde),
ne coche la case « Database migrations are safe and documented » du modèle de pull request qu'avec
elle, et :

- respecte les règles expand/contract ci-dessus, ou explique dans la fiche pourquoi N-1 ne peut pas
  tourner sur le nouveau schéma (le retour arrière devient alors un `down.sql` ou une restauration,
  décidé avant la release) ;
- fournit un `down.sql` qui retire aussi sa ligne de `drizzle.__drizzle_migrations` (SEC-10) ;
- passe le job **Migration drill** (`.github/workflows/migration-drill.yaml`, NTAUTH-145), lancé
  automatiquement sur chaque pull request qui ajoute ou modifie une migration ou change `drizzle-orm`
  dans le catalogue du `package.json` racine : il construit les images de la branche de base (N-1)
  et du commit de fusion de la pull request (N), puis joue `deploy/scripts/rollback-drill.sh`. Le job
  échoue si N-1 ne tourne pas sur le schéma N (connexion, job email écrit par l'API N-1, worker,
  aucune erreur de colonne dans les journaux) ou si le retour arrière ou une migration qui échoue
  laissent un schéma différent de celui de N (`pg_dump --schema-only` comparé). Une migration qui
  viole les règles expand/contract le fait donc échouer : la fiche l'explique alors, et le retour
  arrière décidé avant la release (`down.sql` ou restauration) remplace celui par les digests.

Le job tourne sans aucun secret réel et ne publie rien (registre jetable sur `127.0.0.1`, secrets
générés), avec un cache BuildKit des images de N-1 ; il se relance à la main par `workflow_dispatch`
(N-1 au choix, par défaut le premier parent). Son résumé (migrations ajoutées, durées,
indisponibilités) est dans le résumé du run. Mesures locales et contre-épreuves :
[`2026-12-26-migration-drill-ci-local.md`](evidence/2026-12-26-migration-drill-ci-local.md).
