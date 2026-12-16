import type { SQL } from "bun";
import { drizzle } from "drizzle-orm/bun-sql";

import type { DatabaseService, DrizzleDb } from "./database.service.js";
import * as schema from "./schema.js";

export type TestQueryHandler = (query: string, params: unknown[]) => unknown[] | Promise<unknown[]>;

function makeSqlQuery(resultPromise: Promise<unknown[]>) {
  return Object.assign(resultPromise, {
    values: () => resultPromise,
  });
}

export interface TestBunSqlOptions {
  readonly recordTransactions?: boolean;
}

export function createTestBunSqlClient(
  handler: TestQueryHandler,
  options: TestBunSqlOptions = {},
): SQL {
  const client = {
    unsafe(query: string, params: unknown[] = []) {
      const result = Promise.resolve().then(() => handler(query, params));
      return makeSqlQuery(result);
    },
    async begin<T>(
      modeOrCallback: string | ((tx: unknown) => Promise<T>),
      maybeCallback?: (tx: unknown) => Promise<T>,
    ): Promise<T> {
      const callback = typeof modeOrCallback === "function" ? modeOrCallback : maybeCallback;
      if (!callback) {
        throw new Error("Transaction callback is required");
      }
      if (options.recordTransactions) {
        await handler("begin", []);
      }
      try {
        const result = await callback(client);
        if (options.recordTransactions) {
          await handler("commit", []);
        }
        return result;
      } catch (error) {
        if (options.recordTransactions) {
          await handler("rollback", []);
        }
        throw error;
      }
    },
  };
  return client as unknown as SQL;
}

export function createTestDrizzleDb(
  handler: TestQueryHandler,
  options: TestBunSqlOptions = {},
): DrizzleDb {
  return drizzle({ client: createTestBunSqlClient(handler, options), schema });
}

export function createTestDatabaseService(
  handler: TestQueryHandler,
  options: TestBunSqlOptions = {},
): DatabaseService {
  return { db: createTestDrizzleDb(handler, options) } as unknown as DatabaseService;
}
