// Owned by lot L2 after the socle (spec 3.1).
import { Type, type StaticDecode } from "typebox";
import {
  CursorQuerySchema,
  DateTimeSchema,
  ExtendObject,
  PageOf,
  ServiceKeySchema,
  UserIdSchema,
  UuidSchema,
} from "./common";

export const AuditOutcomeSchema = Type.Union([
  Type.Literal("success"),
  Type.Literal("denied"),
  Type.Literal("failure"),
]);
export const AuditActorTypeSchema = Type.Union([Type.Literal("user"), Type.Literal("system"), Type.Literal("client")]);
export const AuditMetadataSchema = Type.Record(
  Type.String({ maxLength: 64 }),
  Type.Union([Type.String({ maxLength: 512 }), Type.Number(), Type.Boolean(), Type.Null()]),
  { maxProperties: 32 }
);

export const AuditEventSchema = Type.Object(
  {
    id: UuidSchema,
    createdAt: DateTimeSchema,
    requestId: UuidSchema,
    actor: Type.Object(
      {
        type: AuditActorTypeSchema,
        userId: Type.Union([UserIdSchema, Type.Null()]),
        label: Type.Union([Type.String({ maxLength: 320 }), Type.Null()]),
        clientId: Type.Union([Type.String({ maxLength: 128 }), Type.Null()]),
      },
      { additionalProperties: false }
    ),
    action: Type.String({ maxLength: 128 }),
    outcome: AuditOutcomeSchema,
    resourceType: Type.String({ maxLength: 64 }),
    resourceId: Type.Union([Type.String({ maxLength: 256 }), Type.Null()]),
    organizationId: Type.Union([UuidSchema, Type.Null()]),
    service: Type.Union([ServiceKeySchema, Type.Null()]),
    /** Only the keys of the domain allowlist, scalar values. */
    metadata: AuditMetadataSchema,
  },
  { additionalProperties: false }
);
export const AuditQuerySchema = ExtendObject(
  CursorQuerySchema,
  Type.Object({
    organizationId: Type.Optional(UuidSchema),
    service: Type.Optional(ServiceKeySchema),
    actorUserId: Type.Optional(UserIdSchema),
    action: Type.Optional(Type.String({ maxLength: 128, pattern: "^[a-z][a-z0-9_.*-]*$" })),
    outcome: Type.Optional(AuditOutcomeSchema),
    from: Type.Optional(DateTimeSchema),
    to: Type.Optional(DateTimeSchema),
  })
);
export const AuditPageSchema = PageOf(AuditEventSchema);
/** Export filters: the listing filters without pagination. */
export const AuditExportQuerySchema = Type.Object(
  {
    organizationId: Type.Optional(UuidSchema),
    service: Type.Optional(ServiceKeySchema),
    actorUserId: Type.Optional(UserIdSchema),
    action: Type.Optional(Type.String({ maxLength: 128, pattern: "^[a-z][a-z0-9_.*-]*$" })),
    outcome: Type.Optional(AuditOutcomeSchema),
    from: Type.Optional(DateTimeSchema),
    to: Type.Optional(DateTimeSchema),
  },
  { additionalProperties: false }
);
/** Response header set to `true` when the export stopped at 10 000 rows. */
export const AUDIT_EXPORT_TRUNCATED_HEADER = "x-ntauth-export-truncated";
export const AuditScopesSchema = Type.Object(
  {
    platform: Type.Boolean(),
    organizations: Type.Array(
      Type.Object({ id: UuidSchema, name: Type.String({ maxLength: 160 }) }, { additionalProperties: false }),
      { maxItems: 500 }
    ),
    services: Type.Array(ServiceKeySchema, { maxItems: 500 }),
  },
  { additionalProperties: false }
);

export type AuditEvent = StaticDecode<typeof AuditEventSchema>;
export type AuditQuery = StaticDecode<typeof AuditQuerySchema>;
