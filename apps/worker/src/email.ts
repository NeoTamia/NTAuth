import { decryptEmailPayload, KeyringError, type Keyring } from "@neotamia/ntauth-database";
import type { ClaimedJob } from "./queue";
import { isEmailTemplate, renderEmail } from "./templates";

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
  html: string;
  /** Stable per job, so a retried send is recognisable as the same message. */
  messageId: string;
}

export interface Mailer {
  send(message: OutgoingEmail): Promise<void>;
}

/** Failure with a stable class: the database stores the code, never the SMTP server's message. */
export class JobFailure extends Error {
  constructor(
    readonly code: string,
    readonly permanent: boolean
  ) {
    super(code);
    this.name = "JobFailure";
  }
}

export function classifySmtpError(error: unknown): JobFailure {
  if (error instanceof JobFailure) return error;
  const code = (error as { code?: unknown }).code;
  const responseCode = Number((error as { responseCode?: unknown }).responseCode);
  if (code === "ETIMEDOUT" || code === "ETIMEOUT") return new JobFailure("SMTP_TIMEOUT", false);
  if (code === "ECONNECTION" || code === "ECONNREFUSED" || code === "ESOCKET" || code === "EDNS") {
    return new JobFailure("SMTP_CONNECTION", false);
  }
  if (code === "EAUTH") return new JobFailure("SMTP_AUTH", false);
  // No TLS with the relay (V2-02): retried, the operator sees a stable code.
  if (code === "ETLS") return new JobFailure("SMTP_TLS", false);
  if (Number.isInteger(responseCode) && responseCode >= 500) return new JobFailure("SMTP_REJECTED", true);
  if (Number.isInteger(responseCode) && responseCode >= 400) return new JobFailure("SMTP_TEMPORARY", false);
  return new JobFailure("SMTP_FAILED", false);
}

export function createEmailHandler(options: { keyring: Keyring; mailer: Mailer; messageIdDomain: string }) {
  return async (job: ClaimedJob): Promise<void> => {
    const template = job.payload.template;
    if (!isEmailTemplate(template)) throw new JobFailure("TEMPLATE_UNKNOWN", true);
    if (!job.encryptedPayload) throw new JobFailure("PAYLOAD_MISSING", true);
    let secret;
    try {
      secret = decryptEmailPayload(options.keyring, job.encryptedPayload);
    } catch (error) {
      // A missing key version can come back after a configuration fix: retry instead of dropping.
      throw new JobFailure(
        error instanceof KeyringError ? "KEY_UNAVAILABLE" : "PAYLOAD_INVALID",
        !(error instanceof KeyringError)
      );
    }
    let rendered;
    try {
      rendered = renderEmail(template, secret.variables as never);
    } catch {
      throw new JobFailure("TEMPLATE_RENDER_FAILED", true);
    }
    try {
      await options.mailer.send({ to: secret.to, ...rendered, messageId: `<${job.id}@${options.messageIdDomain}>` });
    } catch (error) {
      throw classifySmtpError(error);
    }
  };
}
