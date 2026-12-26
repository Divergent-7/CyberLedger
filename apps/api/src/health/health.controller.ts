import { Controller, Get, Headers, Logger, ServiceUnavailableException } from "@nestjs/common";
import { SkipThrottle } from "@nestjs/throttler";
import { sql } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import { RedisService } from "../redis/redis.service.js";

interface HealthRow extends Record<string, unknown> {
  server_time: Date | string;
  database: string;
  version: string;
}

const RAILWAY_PROBE_HOST = "healthcheck.railway.app";

@Controller("health")
@SkipThrottle()
export class HealthController {
  private readonly logger = new Logger(HealthController.name);
  private databaseAnswered = false;

  constructor(
    private readonly database: DatabaseService,
    private readonly redis: RedisService,
  ) {}

  /**
   * Railway probes this every 30 seconds for the life of the deployment. A query each time keeps
   * Neon from ever suspending, which uses up the plan's monthly compute, so once Postgres has
   * answered, Railway's probe checks only Redis. Everyone else gets a live check.
   */
  @Get()
  async getHealth(@Headers("host") host?: string) {
    const skipDatabase = host === RAILWAY_PROBE_HOST && this.databaseAnswered;
    const row = skipDatabase ? undefined : await this.queryDatabase();

    const redisStatus = await this.redis.ping();
    if (redisStatus === "error") {
      throw new ServiceUnavailableException({
        status: "error",
        message: "Redis connection failed",
        redis: redisStatus,
      });
    }

    const serverTime =
      row?.server_time instanceof Date ? row.server_time.toISOString() : (row?.server_time ?? null);

    return {
      status: "ok",
      database: row?.database ?? null,
      serverTime,
      postgresVersion: row?.version ?? null,
      branch: process.env.NEON_BRANCH ?? null,
      redis: redisStatus,
    };
  }

  private async queryDatabase(): Promise<HealthRow | undefined> {
    try {
      const result = await this.database.db.execute<HealthRow>(
        sql`SELECT now() AS server_time, current_database() AS database, version() AS version`,
      );
      this.databaseAnswered = true;
      return result[0] as HealthRow | undefined;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.error(`Database health check failed: ${message}`);
      throw new ServiceUnavailableException({
        status: "error",
        message: "Database connection failed",
      });
    }
  }
}
