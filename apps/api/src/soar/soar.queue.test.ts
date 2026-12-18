import { afterEach, describe, expect, it } from "bun:test";

import { RedisService } from "../redis/redis.service.js";
import { SoarQueueService } from "./soar.queue.js";

describe.serial("SoarQueueService", () => {
  const originalRedisUrl = process.env.REDIS_URL;

  afterEach(() => {
    if (originalRedisUrl === undefined) {
      delete process.env.REDIS_URL;
    } else {
      process.env.REDIS_URL = originalRedisUrl;
    }
  });

  it(
    "returns without a job instead of hanging when Redis is unreachable",
    async () => {
      process.env.REDIS_URL = "redis://127.0.0.1:1";
      const queue = new SoarQueueService(new RedisService());
      try {
        const jobId = await queue.scheduleAutoUnblock(
          {
            organizationId: "22222222-2222-4222-8222-222222222222",
            mitigationId: "019a4f30-7c1b-7000-8000-000000000501",
            targetIp: "203.0.113.45",
            incidentId: null,
          },
          new Date(Date.now() + 60_000),
        );
        expect(jobId).toBeNull();
      } finally {
        await queue.onModuleDestroy();
      }
    },
    { timeout: 3_000 },
  );
});
