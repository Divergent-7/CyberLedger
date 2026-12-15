import { Injectable, type OnModuleDestroy } from "@nestjs/common";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";

import { loadMonorepoEnv } from "./env.js";
import * as schema from "./schema.js";

export type DrizzleDb = NodePgDatabase<typeof schema>;
export type DrizzleTransaction = Parameters<Parameters<DrizzleDb["transaction"]>[0]>[0];
export type DrizzleDbClient = DrizzleDb | DrizzleTransaction;

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private readonly pool: Pool;
  readonly db: DrizzleDb;

  constructor() {
    loadMonorepoEnv("DATABASE_URL");

    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error(
        "DATABASE_URL is not set. Run `neon deploy` or `neon env pull` in the repository root.",
      );
    }

    this.pool = new Pool({
      connectionString,
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
    });

    this.db = drizzle(this.pool, { schema });
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }
}
