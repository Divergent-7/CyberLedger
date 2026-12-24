import { afterEach, describe, expect, it } from "bun:test";

import { ServiceUnavailableException } from "@nestjs/common";

import { RedisService } from "../redis/redis.service.js";
import { IngestQueueService } from "./ingest.queue.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

const BATCH: IngestBatchJobData = {
  organizationId: "22222222-2222-4222-8222-222222222222",
  apiKeyId: "11111111-1111-4111-8111-111111111111",
  receivedAt: "2026-12-03T18:10:00.000Z",
  hostKey: "prod-edge-01",
  hostname: "prod-edge-01",
  hostIp: null,
  osInfo: null,
  agentVersion: null,
  events: [],
};

describe.serial("IngestQueueService", () => {
  const originalRedisUrl = process.env.REDIS_URL;

  afterEach(() => {
    if (originalRedisUrl === undefined) {
      delete process.env.REDIS_URL;
    } else {
      process.env.REDIS_URL = originalRedisUrl;
    }
  });

  it(
    "rejects with 503 instead of hanging when Redis is unreachable",
    async () => {
      process.env.REDIS_URL = "redis://127.0.0.1:1";
      const queue = new IngestQueueService(new RedisService());
      try {
        await expect(queue.enqueueBatch(BATCH, null)).rejects.toBeInstanceOf(
          ServiceUnavailableException,
        );
      } finally {
        await queue.onModuleDestroy();
      }
    },
    { timeout: 3_000 },
  );
});
