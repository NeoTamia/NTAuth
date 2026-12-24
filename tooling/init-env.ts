// Creates .env from .env.example with freshly generated development secrets. Refuses to overwrite
// an existing .env. `--devcontainer` points the URLs at the Compose network namespace instead.
import { existsSync } from "node:fs";

if (existsSync(".env")) {
  console.error(".env already exists; delete it first to regenerate the secrets");
  process.exit(1);
}

const secret = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64");
let content = await Bun.file(".env.example").text();
content = content
  .replace(/^BETTER_AUTH_SECRETS=.*$/m, `BETTER_AUTH_SECRETS=1:${secret()}`)
  .replace(/^DATA_ENCRYPTION_KEYS=.*$/m, `DATA_ENCRYPTION_KEYS=v1:${secret()}`);
if (process.argv.includes("--devcontainer")) {
  content = content
    .replaceAll("127.0.0.1:55632", "127.0.0.1:5432")
    .replaceAll("redis://127.0.0.1:56479", "redis://redis:6379");
}
await Bun.write(".env", content);
console.info(".env created with generated development secrets");
