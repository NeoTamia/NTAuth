// French transactional emails (D8: product text in French). Plain text plus a minimal HTML part;
// values are escaped, links only come from the encrypted payload written by the API.
import type { EmailTemplate, EmailTemplateVariables } from "@neotamia/ntauth-database";

export interface RenderedEmail {
  subject: string;
  text: string;
  html: string;
}

const ROLE_LABELS: Record<EmailTemplateVariables["email.invitation"]["role"], string> = {
  owner: "propriétaire",
  admin: "administrateur",
  member: "membre",
};

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return (
    new Intl.DateTimeFormat("fr-FR", { dateStyle: "long", timeStyle: "short", timeZone: "UTC" }).format(date) + " (UTC)"
  );
}

function layout(paragraphs: string[], link?: { url: string; label: string }): string {
  const body = paragraphs.map(paragraph => `<p>${escapeHtml(paragraph)}</p>`).join("\n");
  const button = link ? `<p><a href="${escapeHtml(link.url)}">${escapeHtml(link.label)}</a></p>` : "";
  return `<!doctype html><html lang="fr"><body>${body}${button}<p>L'équipe NeoTamia</p></body></html>`;
}

const SIGNATURE = "\n\nL'équipe NeoTamia";

/**
 * A name on one line (V2-10). The API refuses line breaks in names, but a row written before that
 * rule, or by another path, must not turn into paragraphs or links of an authentic email.
 */
// oxlint-disable-next-line eslint/no-control-regex -- control characters are what this removes.
const LINE_BREAKING = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
function oneLine(value: string): string {
  return value.replace(LINE_BREAKING, " ").trim();
}

type Renderers = { [T in EmailTemplate]: (variables: EmailTemplateVariables[T]) => RenderedEmail };

const RENDERERS: Renderers = {
  "email.invitation": variables => {
    const inviterName = oneLine(variables.inviterName);
    const organizationName = oneLine(variables.organizationName);
    const lines = [
      `${inviterName} vous invite à rejoindre ${organizationName} sur NTAuth en tant que ${ROLE_LABELS[variables.role]}.`,
      `Ce lien est valable jusqu'au ${formatDate(variables.expiresAt)} et ne peut servir qu'une fois.`,
      "Si vous n'attendiez pas cette invitation, ignorez cet email.",
    ];
    return {
      subject: `Invitation à rejoindre ${organizationName}`,
      text: `${lines.join("\n\n")}\n\nAccepter l'invitation : ${variables.acceptUrl}${SIGNATURE}`,
      html: layout(lines, { url: variables.acceptUrl, label: "Accepter l'invitation" }),
    };
  },
  "email.password_reset": variables => {
    const lines = [
      "Une réinitialisation du mot de passe de votre compte NTAuth a été demandée.",
      `Ce lien est valable jusqu'au ${formatDate(variables.expiresAt)} et ne peut servir qu'une fois. Une fois le mot de passe changé, toutes vos sessions seront fermées.`,
      "Si vous n'êtes pas à l'origine de cette demande, ignorez cet email : votre mot de passe reste inchangé.",
    ];
    return {
      subject: "Réinitialisation de votre mot de passe",
      text: `${lines.join("\n\n")}\n\nChoisir un nouveau mot de passe : ${variables.resetUrl}${SIGNATURE}`,
      html: layout(lines, { url: variables.resetUrl, label: "Choisir un nouveau mot de passe" }),
    };
  },
  "email.mfa_changed": variables => {
    const lines = [
      `L'application d'authentification de votre compte NTAuth a été remplacée le ${formatDate(variables.changedAt)}.`,
      "L'ancien appareil ne permet plus de vous connecter. Si vous n'êtes pas à l'origine de ce changement, contactez immédiatement un administrateur.",
    ];
    return {
      subject: "Votre double authentification a changé",
      text: lines.join("\n\n") + SIGNATURE,
      html: layout(lines),
    };
  },
  "email.mfa_reset": variables => {
    const lines = [
      `Un administrateur a réinitialisé la double authentification de votre compte NTAuth le ${formatDate(variables.resetAt)}.`,
      "Vous devrez enrôler un nouvel appareil à votre prochaine connexion. Si vous n'avez pas demandé cette réinitialisation, contactez un administrateur.",
    ];
    return {
      subject: "Votre double authentification a été réinitialisée",
      text: lines.join("\n\n") + SIGNATURE,
      html: layout(lines),
    };
  },
};

export function isEmailTemplate(value: unknown): value is EmailTemplate {
  return typeof value === "string" && Object.hasOwn(RENDERERS, value);
}

export function renderEmail<T extends EmailTemplate>(template: T, variables: EmailTemplateVariables[T]): RenderedEmail {
  return RENDERERS[template](variables);
}
