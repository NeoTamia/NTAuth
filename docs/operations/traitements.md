# Registre des traitements : exploitation

Note courte pour le registre des traitements (RGPD, article 30) du responsable de traitement qui
exploite NTAuth. Elle ne couvre que les données que l'exploitation ajoute aux comptes eux-mêmes.

## Diagnostic des emails en échec (NTAUTH-144)

| Rubrique              | Contenu                                                                                                                                                                                             |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Finalité              | Diagnostiquer un email transactionnel (invitation, réinitialisation, changement de double authentification) que le worker n'a pas pu remettre, et retrouver la personne à recontacter.              |
| Base légale           | Intérêt légitime : faire fonctionner le service d'authentification et prévenir l'utilisateur concerné.                                                                                              |
| Personnes concernées  | Destinataires des emails transactionnels : utilisateurs et personnes invitées.                                                                                                                      |
| Donnée                | Indice du destinataire : première lettre de l'adresse et domaine (`a•••@example.com`), colonne `jobs.recipient_hint`. Jamais l'adresse complète ni le contenu du message (liens, jetons).           |
| Minimisation          | Le masquage est fait à la mise en file ; la base refuse toute autre forme (`jobs_recipient_hint_check`). Le reste du job (adresse, variables) est chiffré puis effacé en fin de vie (SEC-11).       |
| Accès                 | Platform administrateurs avec élévation MFA active, par `GET /api/v1/email-jobs` et la page `/admin`. Le refus opposé à un compte qui n'est pas platform admin est audité (`authorization.denied`). |
| Durée de conservation | Celle du job : purge horaire des jobs terminés depuis plus de `JOB_RETENTION_DAYS` jours (30 par défaut). Les sauvegardes suivent leur propre rotation (`backups.md`).                              |
| Destinataires         | Aucun en dehors des administrateurs de la plateforme ; aucune transmission à un tiers.                                                                                                              |
