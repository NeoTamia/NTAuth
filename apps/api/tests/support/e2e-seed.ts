// Prepares the browser tests: migrates and empties TEST_DATABASE_URL, then seeds the user
// E2E_USER_EMAIL with the password E2E_USER_PASSWORD (Better Auth hash).
import { schema } from "@neotamia/ntauth-database";
import { createTestDatabase, insertTestUser } from "@neotamia/ntauth-database/test-support";
import { hashPassword } from "better-auth/crypto";

const email = process.env.E2E_USER_EMAIL;
const password = process.env.E2E_USER_PASSWORD;
if (!email || !password) throw new Error("E2E_USER_EMAIL and E2E_USER_PASSWORD are required");

const { client, db } = await createTestDatabase({ max: 1 });
try {
  const user = await insertTestUser(db, { email, name: "Alice E2E" });
  await db.insert(schema.account).values({
    id: `acc_${user.id}`,
    accountId: user.id,
    providerId: "credential",
    userId: user.id,
    password: await hashPassword(password),
  });
} finally {
  await client.end();
}
