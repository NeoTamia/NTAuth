import type { Database, Executor, Transaction } from "./client";
import type { Keyring } from "./keyring";
import { jobs } from "./schema/jobs";
import { withTransaction } from "./transaction";

/**
 * Transactional email templates (rendered in French by the worker). Every variable is personal
 * or secret, so all of them travel in `encrypted_payload`; the clear `payload` only names the
 * template and the locale (SEC-11).
 */
export interface EmailTemplateVariables {
  "email.invitation": {
    organizationName: string;
    role: "owner" | "admin" | "member";
    inviterName: string;
    /** `https://<origin>/invitations/accept#token=<token>`: the token stays in the fragment. */
    acceptUrl: string;
    expiresAt: string;
  };
  "email.password_reset": { resetUrl: string; expiresAt: string };
  "email.mfa_changed": { changedAt: string };
  "email.mfa_reset": { resetAt: string };
}

export type EmailTemplate = keyof EmailTemplateVariables;
export const EMAIL_TEMPLATES = Object.freeze([
  "email.invitation",
  "email.password_reset",
  "email.mfa_changed",
  "email.mfa_reset",
] as const satisfies readonly EmailTemplate[]);

export const EMAIL_JOB_TYPE = "email" as const;

/** Clear part of an email job. */
export interface EmailJobPayload {
  [key: string]: string;
  template: EmailTemplate;
  locale: "fr";
}

/** Encrypted part of an email job. */
export interface EmailSecretPayload<T extends EmailTemplate = EmailTemplate> {
  to: string;
  variables: EmailTemplateVariables[T];
}

export interface EnqueueEmailInput<T extends EmailTemplate> {
  template: T;
  to: string;
  variables: EmailTemplateVariables[T];
  /** Idempotency key, for example `invitation:<id>`; a duplicate enqueue is a no-op. */
  deduplicationKey?: string;
  maxAttempts?: number;
}

/**
 * `alice@example.com` -> `a•••@example.com`: enough to recognise a recipient, not to read it. The
 * only form of the address stored in clear (`jobs.recipient_hint`, NTAUTH-144); the database refuses
 * any other shape (`jobs_recipient_hint_check`).
 */
export function maskEmail(address: string): string {
  const at = address.lastIndexOf("@");
  if (at <= 0 || at === address.length - 1) return "•••";
  // First code point, not first UTF-16 unit: a lone surrogate would not survive the database.
  const initial = Array.from(address.slice(0, at))[0] ?? "";
  return `${initial === "@" ? "" : initial}•••${address.slice(at)}`;
}

/** Writes an email job in the caller's transaction. Returns the job ID (existing one on duplicate). */
export async function enqueueEmail<T extends EmailTemplate>(
  executor: Executor,
  keyring: Keyring,
  input: EnqueueEmailInput<T>
): Promise<string> {
  const secret: EmailSecretPayload<T> = { to: input.to, variables: input.variables };
  const payload: EmailJobPayload = { template: input.template, locale: "fr" };
  const [row] = await executor
    .insert(jobs)
    .values({
      type: EMAIL_JOB_TYPE,
      deduplicationKey: input.deduplicationKey ?? null,
      payload,
      encryptedPayload: keyring.encrypt("outbox", JSON.stringify(secret)),
      recipientHint: maskEmail(input.to),
      maxAttempts: input.maxAttempts ?? 5,
    })
    .onConflictDoUpdate({ target: jobs.deduplicationKey, set: { deduplicationKey: input.deduplicationKey ?? null } })
    .returning({ id: jobs.id });
  if (!row) throw new Error("Email job insert returned no row");
  return row.id;
}

export interface Outbox {
  enqueueEmail<T extends EmailTemplate>(input: EnqueueEmailInput<T>): Promise<string>;
}

/**
 * Runs a domain mutation and the emails it triggers in one transaction: either both commit or
 * neither does, so an email never announces a change that rolled back.
 */
export function transactWithEmail<T>(
  db: Database,
  keyring: Keyring,
  work: (tx: Transaction, outbox: Outbox) => Promise<T>
): Promise<T> {
  return withTransaction(db, tx => work(tx, { enqueueEmail: input => enqueueEmail(tx, keyring, input) }));
}

/** Decrypts the secret part of an email job (worker side). */
export function decryptEmailPayload(keyring: Keyring, encryptedPayload: string): EmailSecretPayload {
  const value = JSON.parse(keyring.decrypt("outbox", encryptedPayload)) as unknown;
  if (
    !value ||
    typeof value !== "object" ||
    typeof (value as { to?: unknown }).to !== "string" ||
    typeof (value as { variables?: unknown }).variables !== "object"
  ) {
    throw new Error("Email payload has an unexpected shape");
  }
  return value as EmailSecretPayload;
}
