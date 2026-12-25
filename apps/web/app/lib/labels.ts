// French labels of the contract enumerations, scopes and OAuth error codes. Server messages are
// never shown as is (spec 5.1); every displayed value goes through one of these tables.
import type {
  MembershipStatus,
  OAuthScope,
  OrganizationRole,
  OrganizationStatus,
  UserStatus,
} from "@neotamia/ntauth-contracts";

type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

export const ROLE_LABELS: Record<OrganizationRole, string> = {
  owner: "Propriétaire",
  admin: "Administrateur",
  member: "Membre",
};

export const MEMBERSHIP_STATUS: Record<MembershipStatus, { label: string; tone: Tone }> = {
  active: { label: "Actif", tone: "success" },
  suspended: { label: "Suspendu", tone: "warning" },
  removed: { label: "Retiré", tone: "neutral" },
};

export const USER_STATUS: Record<UserStatus, { label: string; tone: Tone }> = {
  active: { label: "Actif", tone: "success" },
  suspended: { label: "Suspendu", tone: "warning" },
  deactivated: { label: "Désactivé", tone: "neutral" },
  deleted: { label: "Supprimé", tone: "danger" },
};

export const ORGANIZATION_STATUS: Record<OrganizationStatus, { label: string; tone: Tone }> = {
  active: { label: "Active", tone: "success" },
  suspended: { label: "Suspendue", tone: "warning" },
};

export const ACTIVE_STATUS: Record<"active" | "inactive", { label: string; tone: Tone }> = {
  active: { label: "Actif", tone: "success" },
  inactive: { label: "Inactif", tone: "neutral" },
};

export const GRANT_STATUS: Record<"active" | "inactive" | "revoked", { label: string; tone: Tone }> = {
  active: { label: "Actif", tone: "success" },
  inactive: { label: "Désactivé", tone: "neutral" },
  revoked: { label: "Révoqué", tone: "danger" },
};

export const MFA_STATE: Record<"not_enrolled" | "pending" | "verified", { label: string; tone: Tone }> = {
  not_enrolled: { label: "Non activée", tone: "neutral" },
  pending: { label: "En attente de confirmation", tone: "warning" },
  verified: { label: "Activée", tone: "success" },
};

/** Templates of the outbox emails (`EmailJobSchema.template`); an unknown one shows as "Email". */
const EMAIL_TEMPLATES: Record<string, string> = {
  "email.invitation": "Invitation",
  "email.password_reset": "Réinitialisation du mot de passe",
  "email.mfa_changed": "Double authentification modifiée",
  "email.mfa_reset": "Double authentification réinitialisée",
};
export function emailTemplateLabel(template: string): string {
  return EMAIL_TEMPLATES[template] ?? "Email";
}

export const EMAIL_JOB_STATE: Record<"failed" | "retrying", { label: string; tone: Tone }> = {
  failed: { label: "Abandonné", tone: "danger" },
  retrying: { label: "Nouvel essai prévu", tone: "warning" },
};

/** What the application will be able to do, phrased for the person who consents. */
export const SCOPE_LABELS: Record<OAuthScope, { title: string; detail: string }> = {
  openid: { title: "Vous identifier", detail: "Confirmer qui vous êtes avec votre compte NTAuth." },
  profile: { title: "Voir votre nom", detail: "Le nom affiché de votre compte." },
  email: { title: "Voir votre adresse email", detail: "L'adresse email de votre compte." },
  offline_access: {
    title: "Rester connecté",
    detail: "Garder l'accès sans vous redemander de vous connecter, jusqu'à ce que vous le révoquiez.",
  },
  "ntscout:access": {
    title: "Accéder à NTScout",
    detail: "Utiliser NTScout dans l'organisation choisie, selon les droits qu'elle vous donne.",
  },
};

export function scopeLabel(scope: string, fallback?: string): { title: string; detail: string } {
  return Object.hasOwn(SCOPE_LABELS, scope)
    ? SCOPE_LABELS[scope as OAuthScope]
    : { title: scope, detail: fallback ?? "Permission demandée par l'application." };
}

/** Non-redirectable OAuth errors shown on /error (RFC 6749 and OIDC codes). */
export const OAUTH_ERRORS: Record<string, string> = {
  invalid_request: "La demande de connexion est incomplète ou mal formée.",
  invalid_client: "Cette application n'est pas reconnue par NTAuth.",
  invalid_redirect: "L'adresse de retour de l'application n'est pas autorisée.",
  invalid_redirect_uri: "L'adresse de retour de l'application n'est pas autorisée.",
  unauthorized_client: "Cette application n'est pas autorisée à utiliser cette méthode de connexion.",
  access_denied: "L'accès a été refusé.",
  unsupported_response_type: "Cette application demande un type de réponse non pris en charge.",
  invalid_scope: "L'application demande une permission inconnue.",
  invalid_target: "L'application demande un service inconnu.",
  login_required: "Une connexion est nécessaire.",
  consent_required: "Votre consentement est nécessaire.",
  server_error: "NTAuth a rencontré une erreur inattendue.",
  temporarily_unavailable: "NTAuth est momentanément indisponible.",
};

export const OUTCOME_LABELS: Record<"success" | "denied" | "failure", { label: string; tone: Tone }> = {
  success: { label: "Réussi", tone: "success" },
  denied: { label: "Refusé", tone: "warning" },
  failure: { label: "Échec", tone: "danger" },
};

/** "d'Acme", "de Globex": the French preposition before a name, elided before a vowel or a mute h. */
export function ofName(name: string): string {
  return /^[aeiouyhàâäéèêëîïôöùûü]/i.test(name) ? `d'${name}` : `de ${name}`;
}

export const ROLE_OPTIONS_ALL: readonly { value: OrganizationRole; label: string }[] = [
  { value: "member", label: ROLE_LABELS.member },
  { value: "admin", label: ROLE_LABELS.admin },
  { value: "owner", label: ROLE_LABELS.owner },
];

/** Roles an actor may give: only an owner (or a platform admin) may hand out "owner" (spec 1.3). */
export function roleOptions(canManageOwners: boolean): { value: OrganizationRole; label: string }[] {
  return ROLE_OPTIONS_ALL.filter(option => canManageOwners || option.value !== "owner");
}
