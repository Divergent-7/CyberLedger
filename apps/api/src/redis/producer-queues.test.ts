import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { type AddressInfo, createServer, type Server } from "node:net";

import { IngestQueueService } from "../ingest/ingest.queue.js";
import { SoarQueueService } from "../soar/soar.queue.js";
import { RedisService } from "./redis.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";

// Speaks just enough Redis to accept ioredis's connect handshake and answer every other
// command with a job id, which is what BullMQ's add script returns.
function createStandInRedis(): Server {
  return createServer((socket) => {
    socket.on("data", (chunk) => {
      for (const [, command = ""] of chunk.toString().matchAll(/^\*\d+\r\n\$\d+\r\n(\w+)\r$/gm)) {
        if (/^quit$/i.test(command)) {
          socket.end("+OK\r\n");
        } else {
          socket.write(/^(hello|client)$/i.test(command) ? "+OK\r\n" : "$5\r\njob-1\r\n");
        }
      }
    });
    socket.on("error", () => socket.destroy());
  });
}

// Both queues are created lazily, so the first job after a boot is issued in the same tick as
// the connection. It must wait for that connect instead of failing on a healthy Redis.
describe.serial("first job on a new producer queue", () => {
  const originalRedisUrl = process.env.REDIS_URL;
  const server = createStandInRedis();

  beforeAll(async () => {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    process.env.REDIS_URL = `redis://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    if (originalRedisUrl === undefined) {
      delete process.env.REDIS_URL;
    } else {
      process.env.REDIS_URL = originalRedisUrl;
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("enqueues concurrent first ingest batches", async () => {
    const queue = new IngestQueueService(new RedisService());
    const batch = {
      organizationId: ORG_ID,
      apiKeyId: "11111111-1111-4111-8111-111111111111",
      receivedAt: "2026-12-03T18:10:00.000Z",
      hostKey: "prod-edge-01",
      hostname: "prod-edge-01",
      hostIp: null,
      osInfo: null,
      agentVersion: null,
      events: [],
    };
    try {
      expect(
        await Promise.all([queue.enqueueBatch(batch, null), queue.enqueueBatch(batch, null)]),
      ).toEqual(["job-1", "job-1"]);
    } finally {
      await queue.onModuleDestroy();
    }
  });

  it("schedules the first auto-unblock", async () => {
    const queue = new SoarQueueService(new RedisService());
    try {
      const jobId = await queue.scheduleAutoUnblock(
        {
          organizationId: ORG_ID,
          mitigationId: "019a4f30-7c1b-7000-8000-000000000501",
          targetIp: "203.0.113.45",
          incidentId: null,
        },
        new Date(Date.now() + 60_000),
      );
      expect(jobId).toBe("job-1");
    } finally {
      await queue.onModuleDestroy();
    }
  });
});

// The worker process awaits the sweep at boot, and it also runs ingestion, so an outage must delay
// that boot instead of ending the process.
describe.serial("block expiry sweep at worker boot", () => {
  const originalRedisUrl = process.env.REDIS_URL;

  afterAll(() => {
    if (originalRedisUrl === undefined) {
      delete process.env.REDIS_URL;
    } else {
      process.env.REDIS_URL = originalRedisUrl;
    }
  });

  it("waits for Redis to come up", async () => {
    const server = createStandInRedis();
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    process.env.REDIS_URL = `redis://127.0.0.1:${port}`;

    const redis = new RedisService();
    const connection = redis.createBlockingClient();
    if (!connection) throw new Error("expected a client");
    const firstFailure = new Promise<void>((resolve) => connection.once("error", () => resolve()));
    const queue = new SoarQueueService(redis);
    try {
      const scheduled = queue.scheduleExpirySweep(connection);
      await Promise.race([scheduled, firstFailure]);
      await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));

      await scheduled;
    } finally {
      await queue.onModuleDestroy();
      connection.disconnect();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
