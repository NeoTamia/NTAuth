# Exploitation de NTAuth v2

- [Déploiement](../../deploy/README.md) : Compose de production, secrets, premier démarrage (P1),
  `preflight.sh` et `deploy.sh` ; [Coolify et Infisical](../../deploy/README.md#coolify) (NTAUTH-146).
- [Migrations de production et retour arrière](migrations.md) (NTAUTH-110, 113) : règles
  expand/contract, fiche par migration.
- [Rotation des secrets et des clés](secret-rotation.md) (SEC-15, P9).
- [Sauvegardes et restauration](backups.md).
- [Alertes et premiers gestes](alerts.md).
- [Publication](releases.md) : images signées (cosign keyless, SBOM attesté) et packages npm (TM-12).
- [Preuves](evidence/) : tests de charge (SEC-16), de panne (SEC-28) et exercices de restauration
  (TM-15) datés.
- [Registre des traitements](traitements.md) : données personnelles propres à l'exploitation.
- [Threat model](../security/threat-model.md).
