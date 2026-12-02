import { afterEach, describe, expect, it } from "bun:test";

import {
  DEFAULT_INGEST_JOB_OPTIONS,
  INGEST_DLQ_NAME,
  INGEST_QUEUE_NAME,
} from "./bullmq.constants.js";
import { parseRedisConnectionOptions, RedisService } from "./redis.service.js";

describe("parseRedisConnectionOptions", () => {
  it("parses a standard redis:// URL with BullMQ-safe defaults", () => {
    const parsed = parseRedisConnectionOptions("redis://localhost:6379");

    expect(parsed).toEqual({
      host: "localhost",
      port: 6379,
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
    });
    expect(parsed.tls).toBeUndefined();
  });

  it("defaults port to 6379 when omitted", () => {
    const parsed = parseRedisConnectionOptions("redis://cache.internal");

    expect(parsed.host).toBe("cache.internal");
    expect(parsed.port).toBe(6379);
  });

  it("enables TLS and decodes credentials and database index for rediss:// URLs", () => {
    const parsed = parseRedisConnectionOptions(
      "rediss://default:p%40ss%2Fword@redis.railway.internal:6380/2",
    );

    expect(parsed).toEqual({
      host: "redis.railway.internal",
      port: 6380,
      username: "default",
      password: "p@ss/word",
      db: 2,
      tls: { servername: "redis.railway.internal" },
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
    });
  });

  it("rejects non-redis protocols and malformed URLs", () => {
    expect(() => parseRedisConnectionOptions("http://localhost:6379")).toThrow(/protocol/i);
    expect(() => parseRedisConnectionOptions("not-a-url")).toThrow(/Invalid REDIS_URL/);
    expect(() => parseRedisConnectionOptions("redis://localhost:6379/notanumber")).toThrow(
      /database index/i,
    );
  });
});

describe("RedisService", () => {
  const originalRedisUrl = process.env.REDIS_URL;

  afterEach(() => {
    if (originalRedisUrl === undefined) {
      delete process.env.REDIS_URL;
    } else {
      process.env.REDIS_URL = originalRedisUrl;
    }
  });

  it("operates gracefully when REDIS_URL is unconfigured", async () => {
    process.env.REDIS_URL = "   ";
    const service = new RedisService();

    expect(service.isConfigured()).toBe(false);
    expect(service.getClient()).toBeNull();
    expect(await service.ping()).toBe("unconfigured");
    expect(await service.getJson("apikey:test")).toBeNull();
    expect(await service.setNxEx("apikey:touch:1", "1", 300)).toBe(false);
    await expect(service.setJson("apikey:test", { ok: true }, 60)).resolves.toBeUndefined();
    await expect(service.del("apikey:test")).resolves.toBeUndefined();
    expect(() => service.getBullMqConnection()).toThrow(/REDIS_URL is not set/);
    await expect(service.onModuleDestroy()).resolves.toBeUndefined();
  });

  it("returns parsed BullMQ connection options when REDIS_URL is configured", () => {
    process.env.REDIS_URL = "rediss://default:secret@redis.example.com:6380/1";
    const service = new RedisService();

    expect(service.isConfigured()).toBe(true);
    expect(service.getBullMqConnection()).toEqual({
      host: "redis.example.com",
      port: 6380,
      username: "default",
      password: "secret",
      db: 1,
      tls: { servername: "redis.example.com" },
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
    });
  });

  it("fails open instead of hanging when Redis is unreachable", async () => {
    process.env.REDIS_URL = "redis://127.0.0.1:1";
    const service = new RedisService();
    try {
      expect(await service.ping()).toBe("error");
      expect(await service.getJson("apikey:unreachable")).toBeNull();
    } finally {
      await service.onModuleDestroy();
    }
  });
});

describe("BullMQ constants", () => {
  it("exports queue names and retry defaults", () => {
    expect(INGEST_QUEUE_NAME).toBe("ingest");
    expect(INGEST_DLQ_NAME).toBe("ingest-dlq");
    expect(DEFAULT_INGEST_JOB_OPTIONS.attempts).toBe(3);
    expect(DEFAULT_INGEST_JOB_OPTIONS.backoff).toEqual({ type: "exponential", delay: 1_000 });
    expect(DEFAULT_INGEST_JOB_OPTIONS.removeOnFail).toBe(false);
  });
});
