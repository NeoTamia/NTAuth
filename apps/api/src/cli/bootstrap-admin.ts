// `bun run db:bootstrap-admin` (P1): applies the migrations, creates the first platform
// administrator only if none exists, and the first signing key (SEC-35). Production input comes from
// NTAUTH_BOOTSTRAP_ADMIN_EMAIL, NTAUTH_BOOTSTRAP_ADMIN_NAME and NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE;
// in a terminal, missing values are asked for (the password without echo).
import { BootstrapAdminConflictError } from "@neotamia/ntauth-database";
import { loadApiEnv } from "../env";
import { bootstrap, type BootstrapInput } from "./bootstrap";

async function readHidden(question: string): Promise<string> {
  process.stdout.write(question);
  const stdin = process.stdin;
  stdin.setRawMode(true);
  stdin.resume();
  let value = "";
  try {
    for await (const chunk of stdin) {
      for (const char of String(chunk)) {
        if (char === "\r" || char === "\n") return value;
        if (char === "\u0003") throw new Error("Interrupted");
        if (char === "\u007f") value = value.slice(0, -1);
        else value += char;
      }
    }
    return value;
  } finally {
    stdin.setRawMode(false);
    stdin.pause();
    process.stdout.write("\n");
  }
}

async function readInput(): Promise<BootstrapInput> {
  const interactive = process.stdin.isTTY === true;
  const email = (process.env.NTAUTH_BOOTSTRAP_ADMIN_EMAIL ?? (interactive ? prompt("Email:") : null))?.trim();
  const name = (process.env.NTAUTH_BOOTSTRAP_ADMIN_NAME ?? (interactive ? prompt("Name:") : null))?.trim();
  const passwordFile = process.env.NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE;
  let password: string | undefined;
  if (passwordFile) password = (await Bun.file(passwordFile).text()).trim();
  else if (interactive) password = await readHidden("Password (12 to 128 characters): ");
  if (!email || !name || !password) {
    throw new Error(
      "Set NTAUTH_BOOTSTRAP_ADMIN_EMAIL, NTAUTH_BOOTSTRAP_ADMIN_NAME and NTAUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE"
    );
  }
  return { email: email.toLowerCase(), name, password };
}

try {
  const result = await bootstrap(await loadApiEnv(), await readInput());
  console.info(result.created ? "Platform administrator created" : "A platform administrator already exists");
  console.info(`Active signing key: ${result.signingKeyId}`);
} catch (error) {
  // Never print the cause: it may quote the input.
  if (error instanceof BootstrapAdminConflictError) console.error("Bootstrap failed: the email is already used");
  else if (error instanceof Error && error.message.startsWith("The password")) console.error(error.message);
  else if (error instanceof Error && error.message.startsWith("Set NTAUTH_")) console.error(error.message);
  else console.error("Bootstrap failed");
  process.exitCode = 1;
}
