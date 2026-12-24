# @neotamia/permissions

Framework-independent IAM policy documents for NeoTamia services: validation
(`validatePolicyDocument`, `parsePolicyDocument`), deny-first evaluation (`evaluatePolicy`),
condition variables, the closed OAuth scope catalogue and the service to audience map.

```ts
import { evaluatePolicy, parsePolicyDocument } from "@neotamia/permissions";

const document = parsePolicyDocument(input, { expectedService: "ntscout" });
const decision = evaluatePolicy({
  action: "ntscout:report:read",
  resource: "ntscout:report:42",
  context: { user: { id: "u1", email_verified: true } },
  statements: document.statements,
});
```

`StringLike` uses a linear glob matcher (`*` any sequence, `?` one code point, full match) and never
builds a regular expression from policy data.
