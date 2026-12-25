import { describe, expect, test } from "bun:test";
import { classifySmtpError, JobFailure } from "@/email";
import { retryDelayMs } from "@/queue";
import { renderEmail } from "@/templates";

describe("email templates", () => {
  const variables = {
    "email.invitation": {
      organizationName: "Acme <script>",
      role: "admin" as const,
      inviterName: "Bob",
      acceptUrl: "https://auth.example.test/invitations/accept#token=abc",
      expiresAt: "2026-12-28T10:00:00.000Z",
    },
    "email.password_reset": {
      resetUrl: "https://auth.example.test/reset-password#token=abc",
      expiresAt: "2026-12-25T10:30:00.000Z",
    },
    "email.mfa_changed": { changedAt: "2026-12-25T10:00:00.000Z" },
    "email.mfa_reset": { resetAt: "2026-12-25T10:00:00.000Z" },
  };

  test.each(Object.keys(variables) as (keyof typeof variables)[])(
    "renders %s in French with escaped HTML",
    template => {
      const email = renderEmail(template, variables[template] as never);
      expect(email.subject.length).toBeGreaterThan(0);
      expect(email.text).toContain("L'équipe NeoTamia");
      expect(email.html).toStartWith('<!doctype html><html lang="fr">');
      expect(email.html).not.toContain("<script>");
      expect(`${email.subject}${email.text}${email.html}`).not.toContain("\u2014");
    }
  );

  test("invitation and reset links keep the token in the fragment", () => {
    const invitation = renderEmail("email.invitation", variables["email.invitation"]);
    expect(invitation.text).toContain("/invitations/accept#token=abc");
    expect(invitation.text).toContain("administrateur");
  });
});

describe("retries", () => {
  test("backoff doubles and is capped at five minutes", () => {
    expect([1, 2, 3].map(retryDelayMs)).toEqual([1_000, 2_000, 4_000]);
    expect(retryDelayMs(30)).toBe(300_000);
  });

  test("SMTP errors map to stable codes, never to server messages", () => {
    expect(
      classifySmtpError(Object.assign(new Error("connect ECONNREFUSED 127.0.0.1"), { code: "ECONNECTION" }))
    ).toMatchObject({
      code: "SMTP_CONNECTION",
      permanent: false,
    });
    expect(classifySmtpError({ responseCode: 550, message: "user unknown alice@example.test" })).toMatchObject({
      code: "SMTP_REJECTED",
      permanent: true,
    });
    expect(classifySmtpError({ responseCode: 451 })).toMatchObject({ code: "SMTP_TEMPORARY", permanent: false });
    expect(classifySmtpError(new JobFailure("X", true)).code).toBe("X");
  });
});

describe("V2-10 names in emails", () => {
  test("SEC-25 V2-10 a multi-line inviter or organization name stays on one line", () => {
    const email = renderEmail("email.invitation", {
      organizationName: "Acme\n\nAccepter l'invitation : https://evil.example/accept",
      role: "member",
      inviterName: "Bob\r\n\nAVIS : lien de verification https://evil.example/verify\u2028",
      acceptUrl: "https://auth.example.test/invitations/accept#token=abc",
      expiresAt: "2026-12-28T10:00:00.000Z",
    });
    expect(email.text.split("\n")[0]).toBe(
      "Bob AVIS : lien de verification https://evil.example/verify vous invite à rejoindre Acme Accepter l'invitation : https://evil.example/accept sur NTAuth en tant que membre."
    );
    expect(email.subject).not.toContain("\n");
  });
});
