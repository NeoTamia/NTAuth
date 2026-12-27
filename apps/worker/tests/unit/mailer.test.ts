// V2-02 (audit v2): the SMTP transport never falls back to plain text when STARTTLS is stripped.
import { describe, expect, test } from "bun:test";
import { classifySmtpError } from "@/email";
import { loadWorkerEnv } from "@/env";
import { createSmtpMailer } from "@/mailer";

interface Relay {
  port: number;
  verbs: string[];
  stop(): void;
}

/** Loopback SMTP peer that never offers STARTTLS: what an on-path stripper presents. */
function strippedRelay(): Relay {
  const verbs: string[] = [];
  let pending = "";
  let collecting = false;
  const server = Bun.listen<undefined>({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open: socket => {
        socket.write("220 relay.test ESMTP\r\n");
      },
      data: (socket, chunk) => {
        pending += Buffer.from(chunk).toString("latin1");
        for (;;) {
          if (collecting) {
            const end = pending.indexOf("\r\n.\r\n");
            if (end < 0) return;
            pending = pending.slice(end + 5);
            collecting = false;
            socket.write("250 queued\r\n");
            continue;
          }
          const eol = pending.indexOf("\r\n");
          if (eol < 0) return;
          const verb = (pending.slice(0, eol).split(" ")[0] ?? "").toUpperCase();
          pending = pending.slice(eol + 2);
          verbs.push(verb);
          if (verb === "EHLO") socket.write("250-relay.test\r\n250-AUTH PLAIN\r\n250 8BITMIME\r\n");
          else if (verb === "STARTTLS") socket.write("454 TLS not available\r\n");
          else if (verb === "AUTH") socket.write("235 ok\r\n");
          else if (verb === "DATA") {
            collecting = true;
            socket.write("354 go\r\n");
          } else if (verb === "QUIT") {
            socket.write("221 bye\r\n");
            socket.end();
          } else socket.write("250 ok\r\n");
        }
      },
    },
  });
  return { port: server.port, verbs, stop: () => server.stop(true) };
}

const base = (port: number, extra: Record<string, string> = {}) => ({
  DATABASE_URL: "postgres://user@127.0.0.1/db",
  DATA_ENCRYPTION_KEYS: `v1:${Buffer.alloc(32, 7).toString("base64")}`,
  SMTP_HOST: "127.0.0.1",
  SMTP_PORT: String(port),
  SMTP_USER: "relay-user",
  SMTP_PASSWORD: "relay-password",
  SMTP_FROM: "NTAuth <no-reply@example.test>",
  ...extra,
});

const message = {
  to: "someone@example.test",
  subject: "Reset",
  text: "https://auth.example.test/reset-password#token=secret",
  html: "<p>reset</p>",
  messageId: "<v2-02@example.test>",
};

describe("V2-02 SMTP transport security", () => {
  test("SEC-28 V2-02 the default transport refuses a relay without STARTTLS before AUTH", async () => {
    const relay = strippedRelay();
    try {
      const env = await loadWorkerEnv(base(relay.port, { NODE_ENV: "production" }));
      const error = await createSmtpMailer(env.smtp)
        .send(message)
        .then(
          () => undefined,
          (failure: unknown) => failure as { code?: string }
        );
      expect(error?.code).toBe("ETLS");
      expect(classifySmtpError(error)).toMatchObject({ code: "SMTP_TLS", permanent: false });
      expect(relay.verbs).not.toContain("AUTH");
      expect(relay.verbs).not.toContain("DATA");
    } finally {
      relay.stop();
    }
  });

  test("SEC-28 V2-02 plain SMTP needs SMTP_ALLOW_INSECURE outside production", async () => {
    const relay = strippedRelay();
    try {
      const env = await loadWorkerEnv(base(relay.port, { NODE_ENV: "development", SMTP_ALLOW_INSECURE: "true" }));
      await createSmtpMailer(env.smtp).send(message);
      expect(relay.verbs).toContain("DATA");
    } finally {
      relay.stop();
    }
  });

  test("SEC-28 V2-02 SMTP_ALLOW_INSECURE is refused in production and must be a boolean", async () => {
    expect(loadWorkerEnv(base(25, { NODE_ENV: "production", SMTP_ALLOW_INSECURE: "true" }))).rejects.toThrow(
      "SMTP_ALLOW_INSECURE is refused in production"
    );
    expect(loadWorkerEnv(base(25, { SMTP_ALLOW_INSECURE: "yes" }))).rejects.toThrow("SMTP_ALLOW_INSECURE must be");
    expect(loadWorkerEnv(base(25, { SMTP_SECURE: "1" }))).rejects.toThrow("SMTP_SECURE must be");
    expect((await loadWorkerEnv(base(465, { SMTP_SECURE: "true" }))).smtp).toMatchObject({
      secure: true,
      allowInsecure: false,
    });
  });
});
