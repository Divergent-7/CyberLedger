import { describe, expect, it } from "bun:test";

import { ServiceUnavailableException } from "@nestjs/common";

import type { DatabaseService } from "../database/database.service.js";
import type { RedisHealthStatus, RedisService } from "../redis/redis.service.js";
import { HealthController } from "./health.controller.js";

function createHealthController(options: {
  dbResult?: { rows: Array<Record<string, unknown>> };
  dbError?: Error;
  redisStatus?: RedisHealthStatus;
}): HealthController {
  const database = {
    db: {
      execute: () => {
        if (options.dbError) {
          return Promise.reject(options.dbError);
        }
        return Promise.resolve(
          options.dbResult ?? {
            rows: [
              {
                server_time: new Date("2026-12-02T12:00:00.000Z"),
                database: "cyberledger",
                version: "PostgreSQL 17",
              },
            ],
          },
        );
      },
    },
  } as unknown as DatabaseService;

  const redis = {
    ping: () => Promise.resolve(options.redisStatus ?? "ok"),
  } as unknown as RedisService;

  return new HealthController(database, redis);
}

describe("HealthController", () => {
  it("reports ok with redis status when database and redis succeed", async () => {
    const controller = createHealthController({ redisStatus: "ok" });

    const response = await controller.getHealth();

    expect(response).toMatchObject({
      status: "ok",
      database: "cyberledger",
      serverTime: "2026-12-02T12:00:00.000Z",
      postgresVersion: "PostgreSQL 17",
      redis: "ok",
    });
  });

  it("treats unconfigured redis as non-fatal", async () => {
    const controller = createHealthController({ redisStatus: "unconfigured" });

    const response = await controller.getHealth();

    expect(response.status).toBe("ok");
    expect(response.redis).toBe("unconfigured");
  });

  it("throws ServiceUnavailableException when redis ping fails", async () => {
    const controller = createHealthController({ redisStatus: "error" });

    await expect(controller.getHealth()).rejects.toBeInstanceOf(ServiceUnavailableException);
  });

  it("throws ServiceUnavailableException when database query fails", async () => {
    const controller = createHealthController({ dbError: new Error("connection refused") });

    await expect(controller.getHealth()).rejects.toBeInstanceOf(ServiceUnavailableException);
  });
});
