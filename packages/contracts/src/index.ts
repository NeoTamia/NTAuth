// Completed in S3 (spec 3.2 and 3.3).
import { Type, type Static } from "typebox";

export const ApiProblemSchema = Type.Object({
  type: Type.String(),
  code: Type.String(),
  title: Type.String(),
  status: Type.Integer(),
  detail: Type.Optional(Type.String()),
  requestId: Type.Optional(Type.String()),
});
export type ApiProblem = Static<typeof ApiProblemSchema>;
