// The only translation table of server error codes (spec 5.1): the UI never shows a server
// message as is. `Record<ProblemCode, string>` makes a new code a compile error until translated.
import type { ProblemCode } from "@neotamia/ntauth-contracts/problems";

export const PROBLEM_MESSAGES: Record<ProblemCode, string> = {
  VALIDATION_ERROR: "Certains champs sont invalides.",
  PARSE_ERROR: "La requête est illisible. Rechargez la page et réessayez.",
  PAYLOAD_TOO_LARGE: "Le contenu envoyé est trop volumineux.",
  UNSUPPORTED_MEDIA_TYPE: "La requête n'a pas le bon format. Rechargez la page et réessayez.",
  CSRF_REJECTED: "Cette action doit être faite depuis NTAuth. Rechargez la page et réessayez.",
  AUTHENTICATION_REQUIRED: "Votre session a expiré. Reconnectez-vous.",
  INVALID_TOKEN: "Votre accès n'est plus valide. Reconnectez-vous.",
  FORBIDDEN: "Vous n'avez pas le droit de faire cette action.",
  NOT_FOUND: "Cette ressource n'existe pas ou n'est pas accessible.",
  MFA_ENROLLMENT_REQUIRED: "Activez la double authentification pour continuer.",
  MFA_CHALLENGE_REQUIRED: "Confirmez votre identité avec votre code de double authentification.",
  MFA_CHALLENGE_INVALID: "Code incorrect.",
  MFA_LOCKED: "Trop de codes incorrects. Réessayez plus tard.",
  RATE_LIMITED: "Trop de tentatives. Réessayez plus tard.",
  CURRENT_PASSWORD_INVALID: "Le mot de passe actuel est incorrect.",
  PASSWORD_RESET_INVALID: "Ce lien de réinitialisation n'est plus valable. Demandez-en un nouveau.",
  INVITATION_INVALID: "Cette invitation n'est plus valable. Contactez la personne qui vous a invité.",
  ORGANIZATION_SLUG_TAKEN: "Cet identifiant d'organisation est déjà utilisé.",
  LAST_OWNER_REQUIRED: "L'organisation doit garder au moins un propriétaire actif.",
  LAST_PLATFORM_ADMIN_REQUIRED: "La plateforme doit garder au moins un administrateur actif.",
  SELF_MODIFICATION_FORBIDDEN: "Vous ne pouvez pas modifier votre propre rôle ou statut.",
  USER_TRANSITION_INVALID: "Ce changement de statut n'est pas possible.",
  SERVICE_KEY_TAKEN: "Cette clé de service est déjà utilisée.",
  CATALOG_ENTRY_EXISTS: "Cette entrée existe déjà dans le catalogue.",
  GROUP_NAME_TAKEN: "Un groupe porte déjà ce nom.",
  POLICY_NAME_TAKEN: "Une policy porte déjà ce nom pour ce service.",
  SERVICE_GRANT_EXISTS: "Cet accès existe déjà.",
  ATTACHMENT_EXISTS: "Cette policy est déjà attachée à ce principal.",
  OAUTH_CLIENT_EXISTS: "Un client OAuth porte déjà cet identifiant.",
  POLICY_INVALID: "La policy contient des erreurs.",
  POLICY_VERSION_CONFLICT: "Quelqu'un a modifié cette policy entre-temps.",
  PRINCIPAL_INVALID: "Ce principal n'existe pas dans l'organisation.",
  ORGANIZATION_CONTEXT_INVALID: "Cette organisation n'est pas disponible pour cette application.",
  NOT_READY: "Le service est momentanément indisponible. Réessayez dans un instant.",
  INTERNAL_ERROR: "Une erreur inattendue est survenue.",
};

/** Network errors and unknown codes. */
export const GENERIC_ERROR_MESSAGE = "Une erreur inattendue est survenue. Réessayez.";
/** Sign-in failures: one message whatever the cause, so accounts are not enumerable. */
export const SIGN_IN_FAILED_MESSAGE = "Email ou mot de passe incorrect.";

export function problemMessage(code: string | undefined): string {
  return code && Object.hasOwn(PROBLEM_MESSAGES, code) ? PROBLEM_MESSAGES[code as ProblemCode] : GENERIC_ERROR_MESSAGE;
}
