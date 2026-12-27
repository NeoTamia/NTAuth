import type { Database, Transaction } from "./client";

export interface TransactionOptions {
  isolationLevel?: "read committed" | "repeatable read" | "serializable";
  accessMode?: "read only" | "read write";
}

/** Runs `work` in one transaction; everything it writes (domain rows, audit, outbox) commits together. */
export function withTransaction<T>(
  db: Database,
  work: (tx: Transaction) => Promise<T>,
  options: TransactionOptions = {}
): Promise<T> {
  return db.transaction(work, options);
}
