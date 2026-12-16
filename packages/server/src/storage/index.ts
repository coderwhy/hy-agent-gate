import type { StorageAdapter } from "./interface.js";
import { PostgresStorage } from "./postgres.js";
import { SqliteStorage } from "./sqlite.js";

export * from "./interface.js";

export function createStorage(databaseUrl: string): StorageAdapter {
  if (databaseUrl.startsWith("postgres://") || databaseUrl.startsWith("postgresql://")) {
    return new PostgresStorage(databaseUrl);
  }
  const filePath = databaseUrl.startsWith("sqlite:") ? databaseUrl.slice("sqlite:".length) : databaseUrl;
  return new SqliteStorage(filePath || ":memory:");
}
