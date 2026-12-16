import { Injectable, type OnModuleDestroy } from "@nestjs/common";
import { SQL } from "bun";
import { type BunSQLDatabase, drizzle } from "drizzle-orm/bun-sql";

import { loadMonorepoEnv } from "./env.js";
import * as schema from "./schema.js";

export type DrizzleDb = BunSQLDatabase<typeof schema>;
export type DrizzleTransaction = Parameters<Parameters<DrizzleDb["transaction"]>[0]>[0];
export type DrizzleDbClient = DrizzleDb | DrizzleTransaction;

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private readonly client: SQL;
  readonly db: DrizzleDb;

  constructor() {
    loadMonorepoEnv("DATABASE_URL");

    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error(
        "DATABASE_URL is not set. Run `neon deploy` or `neon env pull` in the repository root.",
      );
    }

    this.client = new SQL({
      url: connectionString,
      max: 10,
      idleTimeout: 30,
      connectionTimeout: 10,
    });

    this.db = drizzle({ client: this.client, schema });
  }

  async onModuleDestroy(): Promise<void> {
    await this.client.close();
  }
}
