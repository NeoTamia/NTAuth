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
2. **Faire tourner la clé de signature** (section 3, rotation d'urgence) : la nouvelle ligne `jwks` est
   chiffrée avec `s2`. L'ancienne reste publiée 24 h.
3. **Attendre la fin de la grâce de 24 h** (SEC-35), vérifier qu'aucune ligne `jwks` chiffrée en v1
   ne reste utile, puis **retirer `1:`** : `2:<s2>`. Si une ligne en a encore besoin, l'API refuse de
   démarrer avec `Signing key <id> cannot be decrypted with BETTER_AUTH_SECRETS; keep its secret
version` : remettre `1:` et attendre.

Note : les lignes `session` créées sous `s1` restent en base jusqu'à leur expiration (7 jours). Un
refresh token sans `offline_access` vit avec sa session ; une famille `offline_access` lui survit
(décision 3 de `docs/v2/l4-oauth.md`). La spec (SEC-15) demande en plus de révoquer ces sessions et
d'auditer `auth.secret.rotated` ; ce point n'est pas automatisé en V1 (ticket T4, YouTrack
NTAUTH-128). Révoquer les sessions ne coupe pas les familles offline : une rotation planifiée les
garde ; une rotation pour compromission doit aussi les révoquer (révocation globale par un platform
admin, `POST /api/v1/users/:userId/sessions/revoke`, en attendant l'option de T4).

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
- **Rotation d'urgence** (clé compromise, ou étape 2 de la section 1) : un platform admin élevé
  appelle `POST /api/v1/oauth/signing-keys/rotate` avec `{"reason":"emergency"}` (écran
  `/admin/signing-keys`). La réponse ne contient que les `kid`. L'audit `oauth.signing_key.rotated`
  garde l'acteur, le motif et les deux `kid`. La nouvelle clé signe immédiatement ; les tokens signés
  avant restent valides jusqu'à leur expiration ; l'ancienne clé disparaît du JWKS après 24 h.
- Les resource servers (`@neotamia/elysia-auth`) rechargent le JWKS sur un `kid` inconnu : aucun
  redémarrage n'est nécessaire.
- Une clé privée compromise impose aussi de considérer les tokens qu'elle a signés comme suspects :
  révoquer les sessions concernées (`POST /api/v1/users/:userId/sessions/revoke`) si besoin.
