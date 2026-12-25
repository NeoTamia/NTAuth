// Failed email jobs of the outbox, for the platform administration home (NTAUTH-132). A read model
// only: no message content, link or token ever leaves the database through it (SEC-11).
import { Type, type StaticDecode } from "typebox";
import { CursorQuerySchema, DateTimeSchema, ExtendObject, PageOf, UuidSchema } from "./common";

const NullableDateTime = Type.Union([DateTimeSchema, Type.Null()]);

/** `failed`: no attempt left or a permanent error. `retrying`: an attempt failed, another one is scheduled. */
export const EmailJobStateSchema = Type.Union([Type.Literal("failed"), Type.Literal("retrying")]);

export const EmailJobSchema = Type.Object(
  {
    id: UuidSchema,
    /** Template of the message (`email.invitation`...), from the clear part of the job. */
    template: Type.String({ maxLength: 64 }),
    /**
     * Masked recipient (`a•••@example.com`) while the job is still retried. `null` once it failed for
     * good: a terminal job loses its encrypted part, recipient included (SEC-11).
     */
    recipient: Type.Union([Type.String({ maxLength: 320 }), Type.Null()]),
    state: EmailJobStateSchema,
    attempts: Type.Integer({ minimum: 0 }),
    maxAttempts: Type.Integer({ minimum: 1 }),
    /** Stable error class (`SMTP_TIMEOUT`...), never the SMTP server's message. */
    lastErrorCode: Type.Union([Type.String({ maxLength: 64 }), Type.Null()]),
    createdAt: DateTimeSchema,
    /** Next attempt of a `retrying` job; `null` while an attempt runs, and for a `failed` job. */
    nextAttemptAt: NullableDateTime,
    /** When a `failed` job gave up; `null` for a `retrying` job. */
    failedAt: NullableDateTime,
  },
  { additionalProperties: false }
);

export const EmailJobQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({ state: Type.Optional(EmailJobStateSchema) })
);
export const EmailJobPageSchema = PageOf(EmailJobSchema);

export type EmailJobState = StaticDecode<typeof EmailJobStateSchema>;
export type EmailJob = StaticDecode<typeof EmailJobSchema>;
