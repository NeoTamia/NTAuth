import { defineConfig } from "drizzle-kit";

export default defineConfig({
  dialect: "postgresql",
  out: "./migrations",
  schema: "./src/schema/index.ts",
  dbCredentials: { url: process.env.DATABASE_URL ?? "postgres://ntauth:ntauth@127.0.0.1:55632/ntauth" },
});
