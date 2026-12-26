import nodemailer from "nodemailer";
import type { Mailer } from "./email";
import type { WorkerEnv } from "./env";

export function createSmtpMailer(smtp: WorkerEnv["smtp"]): Mailer {
  const transport = nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.secure,
    // V2-02: without TLS from the first byte, STARTTLS is mandatory. Nodemailer only upgrades when
    // the EHLO answer offers it, so an on-path attacker removing the offer would otherwise get the
    // credentials and every reset link in clear. Plain SMTP is an explicit, non-production opt-in.
    requireTLS: !smtp.secure && !smtp.allowInsecure,
    tls: { minVersion: "TLSv1.2" },
    ...(smtp.user && smtp.password ? { auth: { user: smtp.user, pass: smtp.password } } : {}),
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 20_000,
  });
  return {
    async send(message) {
      await transport.sendMail({
        from: smtp.from,
        to: message.to,
        subject: message.subject,
        text: message.text,
        html: message.html,
        messageId: message.messageId,
      });
    },
  };
}
