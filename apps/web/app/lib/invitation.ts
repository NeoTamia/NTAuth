// Invitation helpers. The token leaves the URL on arrival; when an existing account must sign in
// first, it waits in this tab's sessionStorage and is removed once the invitation is accepted.
const KEY = "ntauth.pending-invitation";

export function keepInvitationToken(token: string): void {
  sessionStorage.setItem(KEY, token);
}

export function takeInvitationToken(): string | null {
  return sessionStorage.getItem(KEY);
}

export function forgetInvitationToken(): void {
  sessionStorage.removeItem(KEY);
}

/**
 * Whether a full address can be the one behind a masked address ("a***@acme.test"): same first
 * character, same domain. A hint for the "other account" message; the server decides.
 */
export function matchesMaskedEmail(email: string, masked: string): boolean {
  const [maskedLocal = "", maskedDomain = ""] = masked.toLowerCase().split("@");
  const [local = "", domain = ""] = email.toLowerCase().split("@");
  return domain === maskedDomain && local.startsWith(maskedLocal.replace(/[*•.]+$/, "").slice(0, 1));
}
