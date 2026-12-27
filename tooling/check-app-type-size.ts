// Fails when the declarations of the API's App type grow past a budget (NTAUTH-139). The compiler
// refuses to serialize a type of about 1 MB (TS7056), and Elysia prints every response type inline
// for each route, so a hook or a shared schema that leaks into every route multiplies quickly.
// Run after `bun run build`; the rules that keep the type small are in docs/v2/app-type.md.
import { statSync } from "node:fs";

const FILE = "apps/api/dist/app.d.ts";
// Measured at 289,781 bytes after NTAUTH-139 (866,149 before). The margin covers the routes planned;
// raise it only with the measure that justifies it, and never near the 1 MB limit.
const MAX_BYTES = 400 * 1024;

let size: number;
try {
  size = statSync(FILE).size;
} catch {
  console.error(`${FILE} is missing: run \`bun run build\` first.`);
  process.exit(1);
}

const kb = (bytes: number) => `${Math.round(bytes / 1024)} KiB`;
if (size > MAX_BYTES) {
  console.error(
    `${FILE} is ${kb(size)}, above its budget of ${kb(MAX_BYTES)}. ` +
      "A hook or a shared response schema probably repeats in every route: see docs/v2/app-type.md."
  );
  process.exit(1);
}
console.info(`${FILE}: ${kb(size)} (budget ${kb(MAX_BYTES)})`);
