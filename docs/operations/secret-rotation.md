# Rotation des secrets et des clés (SEC-15, P9)

Trois éléments tournent indépendamment. Aucun ne se remplace « à plat » : chaque liste est versionnée,
la première entrée est active, toutes les entrées déchiffrent ou vérifient.

| Élément                          | Où                                    | Protège                                                                  | Rotation  |
| -------------------------------- | ------------------------------------- | ------------------------------------------------------------------------ | --------- |
| `BETTER_AUTH_SECRETS`            | `deploy/secrets/better_auth_secrets`  | cookies de session, `oauth_query` signées, clés privées `jwks` chiffrées | section 1 |
| `DATA_ENCRYPTION_KEYS`           | `deploy/secrets/data_encryption_keys` | secrets TOTP, payload chiffré de l'outbox                                | section 2 |
| Clés de signature ES256 (`jwks`) | base de données                       | access tokens et ID tokens                                               | section 3 |

Format des listes : `<version>:<base64 de 32 octets>` séparées par des virgules, la première est
active. Générer une valeur : `openssl rand -base64 32`. Ne jamais afficher ni journaliser une valeur ;
éditer le fichier secret avec des droits `0600`.

Sous Coolify (`deploy/README.md#coolify`, NTAUTH-146), `BETTER_AUTH_SECRETS` est dans le projet
Infisical `ntauth-api` et `DATA_ENCRYPTION_KEYS` dans `ntauth-shared` (lu par l'API et le worker) :
« éditer le fichier secret » devient « modifier la valeur dans Infisical », et « redéployer »
redémarrer le service depuis Coolify, puisque les secrets sont lus au démarrage. Les commandes
opérateur (`cli/secret-rotated.js`, `cli/reset-mfa.js`) passent par l'entrypoint :
`docker exec <conteneur api> infisical-entrypoint bun cli/secret-rotated.js ...`. Les identifiants
Universal Auth tournent à part : nouveau client secret de la machine identity, saisi dans la variable
verrouillée de Coolify, redéploiement, révocation de l'ancien.

L'API refuse de démarrer (message sans secret) si une ligne `jwks` n'est déchiffrable par aucune
version de `BETTER_AUTH_SECRETS`, si une valeur chiffrée en base utilise une version absente de
`DATA_ENCRYPTION_KEYS`, ou si `BETTER_AUTH_SECRET` (singulier) est présent. Une erreur de procédure
se voit donc au démarrage, pas en production sous forme de `500`.

## 1. `BETTER_AUTH_SECRETS`

Comportement mesuré en S0 et testé par
`apps/api/tests/integration/oauth/secret-rotation.integration.test.ts` : Better Auth chiffre la clé
privée de chaque ligne `jwks` avec le premier secret et ne la rechiffre jamais ; les cookies et les
`oauth_query` sont signés avec le seul premier secret.

1. **Ajouter la nouvelle version en tête** : passer de `1:<s1>` à `2:<s2>,1:<s1>`, puis redéployer
   l'API (`docker compose ... up -d api`). Effets :
   - tous les utilisateurs sont déconnectés de NTAuth (leurs cookies signés par `s1` sont refusés) ;
   - une autorisation OAuth en cours échoue en `invalid_signature` pendant au plus 10 min
     (`signedQueryExpiresIn`) : l'utilisateur relance depuis NTScout ;
   - les access tokens déjà émis restent valides jusqu'à leur expiration (15 min) ;
   - les refresh tokens restent utilisables (stockés hachés, sans le secret) : un refresh
     `offline_access` survit même à la fin de la session (voir la note ci-dessous).
2. **Enregistrer la rotation** (SEC-15, NTAUTH-128), juste après le redéploiement, avec le mode
   choisi. La commande lit `BETTER_AUTH_SECRETS` pour la version active, applique les révocations
   dans une transaction et écrit un seul audit `auth.secret.rotated` (acteur `system`, `mode`,
   `activeVersion`, `revokedSessions`, `revokedRefreshTokens`) ; elle n'affiche aucun secret.

   ```sh
   # $compose : voir deploy/README.md ; en dev : bun run auth:secret-rotated --mode <mode>
   $compose exec api bun cli/secret-rotated.js --mode scheduled
   $compose exec api bun cli/secret-rotated.js --mode emergency [--revoke-offline-families]
   ```

   | Mode                                       | Sessions   | Access tokens                       | Familles `offline_access`   |
   | ------------------------------------------ | ---------- | ----------------------------------- | --------------------------- |
   | `scheduled` (rotation de routine)          | gardées    | valides jusqu'à expiration (15 min) | gardées                     |
   | `emergency` (`s1` a fuité ou est suspecté) | supprimées | refusés sans `offline_access`       | gardées                     |
   | `emergency --revoke-offline-families`      | supprimées | tous refusés                        | révoquées (`invalid_grant`) |
   - `scheduled` : les lignes `session` restent jusqu'à leur expiration (leurs cookies, signés par
     `s1`, sont refusés de toute façon), donc les access tokens et les refresh sans
     `offline_access` des RP continuent jusqu'à leur terme.
   - `emergency` supprime toutes les sessions, y compris celles ouvertes depuis le redéploiement :
     ces utilisateurs se reconnectent une fois de plus. Les refresh tokens sans `offline_access`
     meurent avec leur session.
   - `--revoke-offline-families` (urgence seulement, option explicite) révoque aussi tous les
     refresh tokens et leurs access tokens : les RP doivent refaire une autorisation. La génération
     `user.auth_generation` des utilisateurs concernés est incrémentée d'abord (V2-04), pour qu'une
     rotation de refresh en vol abandonne ce qu'elle émet.
   - Relancer la commande n'a pas d'autre effet qu'un nouvel audit (et, en urgence, une nouvelle
     déconnexion) : elle ne mémorise pas la version précédente.
   - Vérifier :

     ```sql
     select created_at, metadata from audit_events
     where action = 'auth.secret.rotated' order by created_at desc limit 5;
     ```

3. **Faire tourner la clé de signature** (section 3) : la nouvelle ligne `jwks` est chiffrée avec
   `s2`. Rotation planifiée (`scheduled`) : l'ancienne reste publiée 24 h. Si `s1` a fuité, la clé
   privée chiffrée avec lui est compromise : rotation d'urgence (`emergency`), qui la retire tout de
   suite.
4. **Attendre la fin de la grâce de 24 h** (SEC-35), vérifier qu'aucune ligne `jwks` chiffrée en v1
   ne reste utile, puis **retirer `1:`** : `2:<s2>`. Si une ligne en a encore besoin, l'API refuse de
   démarrer avec `Signing key <id> cannot be decrypted with BETTER_AUTH_SECRETS; keep its secret
version` : remettre `1:` et attendre.

Note : un refresh token sans `offline_access` vit avec sa session ; une famille `offline_access` lui
survit (décision 3 de `docs/v2/l4-oauth.md`), stockée hachée sans le secret. C'est pourquoi seule
l'option `--revoke-offline-families` la coupe. Pour un seul utilisateur, la révocation globale par
un platform admin (`POST /api/v1/users/:userId/sessions/revoke`) suffit.

## 2. `DATA_ENCRYPTION_KEYS`

Testé par `apps/worker/tests/integration/worker.integration.test.ts` (SEC-15).

1. Ajouter la nouvelle version en tête : `v2:<k2>,v1:<k1>`, redéployer **l'API et le worker**.
   Les nouvelles valeurs sont chiffrées en `v2`, les anciennes restent lisibles.
2. Le worker rechiffre progressivement vers `v2` (lots de 100, audit agrégé
   `system.keyring.reencrypted`). Suivre l'avancement :

   ```sql
   select count(*) from mfa_enrollments
   where encrypted_secret like 'v1:%' or pending_encrypted_secret like 'v1:%';
   select count(*) from jobs where encrypted_payload like 'v1:%';
   ```

3. Quand les deux comptes sont à 0, retirer `v1:` et redéployer. Si une valeur `v1` reste, l'API
   refuse de démarrer en nommant la version manquante.

Changer `BETTER_AUTH_SECRETS` ne touche jamais au TOTP ni à l'outbox, et réciproquement.

## 3. Clés de signature (P9, SEC-35)

- La première clé est créée par `db:bootstrap-admin` (jamais par la première requête).
- **Rotation planifiée** : Better Auth crée une nouvelle clé quand l'active a 90 jours ; l'ancienne
  reste publiée 24 h dans le JWKS.
- **Rotation planifiée anticipée** : `POST /api/v1/oauth/signing-keys/rotate` avec
  `{"reason":"scheduled"}` (platform admin élevé, écran `/admin/signing-keys`). La nouvelle clé
  signe immédiatement ; l'ancienne arrête de signer mais reste publiée et acceptée 24 h, le temps
  que les tokens déjà émis (15 min au plus) expirent.
- **Rotation d'urgence** (clé privée compromise ou suspectée, ou étape 2 de la section 1, V2-03) :
  même route avec `{"reason":"emergency"}`.
  - La nouvelle clé signe immédiatement.
  - Toutes les clés publiées jusque-là sont **retirées sur-le-champ** : elles sortent du JWKS
    (`/api/auth/jwks`) et de la liste `/admin/signing-keys`, et le vérificateur de NTAuth refuse
    tout token qu'elles ont signé, qu'il ait été émis avant la rotation ou forgé après (userinfo,
    `effective-policies`). Techniquement, leur fin de signature est reculée de la grâce de 24 h.
  - Conséquence voulue : les access tokens en cours sont refusés. Les clients rafraîchissent avec
    leur refresh token (opaque, non signé, il reste valable) ou se reconnectent.
  - Une autre instance de l'API relit les clés au plus tard après 60 s.
  - L'audit `oauth.signing_key.rotated` garde l'acteur, le motif (`emergency`), les deux `kid` et
    `withdrawnKeys`, le nombre de clés retirées. Pour vérifier :

    ```sql
    select created_at, actor_user_id, metadata from audit_events
    where action = 'oauth.signing_key.rotated' order by created_at desc limit 5;
    ```

  - Les resource servers (`@neotamia/elysia-auth`) gardent le JWKS en cache jusqu'à 10 min ; ils
    demandent toutefois les policies à NTAuth (`effective-policies`), qui refuse le token. Pour
    couper aussi leur cache de clés tout de suite, les redémarrer.
- Les resource servers rechargent le JWKS sur un `kid` inconnu : aucun redémarrage n'est nécessaire
  pour accepter la nouvelle clé.
- Une clé privée compromise impose aussi de considérer les tokens qu'elle a signés comme suspects :
  révoquer les sessions concernées (`POST /api/v1/users/:userId/sessions/revoke`) si besoin.
