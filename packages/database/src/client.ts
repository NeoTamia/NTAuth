import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import { authRelations } from "./schema/relations";

export interface DatabaseOptions {
  /** Pool size; sized by the load test (SEC-14, SEC-16), not fixed. */
  max?: number;
  /** Called for every query, for SQL-count assertions in tests (SEC-14). */
  onQuery?: (query: string) => void;
}

export function createDatabase(databaseUrl: string, options: DatabaseOptions = {}) {
  const client = postgres(databaseUrl, {
    max: options.max ?? 10,
    onnotice: () => {},
    ...(options.onQuery ? { debug: (_connection: number, query: string) => options.onQuery?.(query) } : {}),
  });
  return { client, db: drizzle({ client, relations: authRelations }) };
}

export type DatabaseConnection = ReturnType<typeof createDatabase>;
export type Database = DatabaseConnection["db"];
/** A transaction handle: what repositories receive when they must join the caller's transaction. */
export type Transaction = Parameters<Parameters<Database["transaction"]>[0]>[0];
/** Repositories accept either the database or an open transaction. */
export type Executor = Database | Transaction;
