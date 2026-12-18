import { afterEach, describe, expect, it } from "bun:test";

import { RedisService, validateRedisUrl } from "./redis.service.js";

describe("validateRedisUrl", () => {
  it("accepts redis:// and rediss:// URLs including IP hosts and query parameters", () => {
    expect(validateRedisUrl("redis://localhost:6379")).toBe("redis://localhost:6379");
    expect(validateRedisUrl("rediss://default:p%40ss@redis.railway.internal:6380/2?family=0")).toBe(
      "rediss://default:p%40ss@redis.railway.internal:6380/2?family=0",
    );
    expect(validateRedisUrl("rediss://127.0.0.1:6380")).toBe("rediss://127.0.0.1:6380");
  });

  it("rejects non-redis protocols and malformed URLs", () => {
    expect(() => validateRedisUrl("http://localhost:6379")).toThrow(/protocol/i);
    expect(() => validateRedisUrl("not-a-url")).toThrow(/Invalid REDIS_URL/);
    expect(() => validateRedisUrl("redis://")).toThrow(/Invalid REDIS_URL/);
  });
});

describe.serial("RedisService", () => {
  const originalRedisUrl = process.env.REDIS_URL;

  afterEach(() => {
    if (originalRedisUrl === undefined) {
      delete process.env.REDIS_URL;
    } else {
      process.env.REDIS_URL = originalRedisUrl;
    }
  });

  it("fails fast in constructor when REDIS_URL is invalid", () => {
    process.env.REDIS_URL = "https://not-redis.example.com";
    expect(() => new RedisService()).toThrow(/protocol/i);
  });

  it("operates gracefully when REDIS_URL is unconfigured", async () => {
    process.env.REDIS_URL = "   ";
    const service = new RedisService();

    expect(service.isConfigured()).toBe(false);
    expect(service.getClient()).toBeNull();
    expect(service.createBlockingClient()).toBeNull();
    expect(service.createProducerClient()).toBeNull();
    expect(await service.ping()).toBe("unconfigured");
    expect(await service.getJson("apikey:test")).toBeNull();
    expect(await service.setNxEx("apikey:touch:1", "1", 300)).toBe(false);
    await expect(service.setJson("apikey:test", { ok: true }, 60)).resolves.toBeUndefined();
    await expect(service.del("apikey:test")).resolves.toBeUndefined();
    await expect(service.onModuleDestroy()).resolves.toBeUndefined();
  });

  it("preserves URL query options like family=0 and handles IP rediss URLs via ioredis", async () => {
    process.env.REDIS_URL = "rediss://default:secret@127.0.0.1:1/2?family=0";
    const service = new RedisService();
    try {
      const client = service.getClient();
      expect(client).not.toBeNull();
      expect(client?.options.host).toBe("127.0.0.1");
      expect(client?.options.port).toBe(1);
      expect(client?.options.db).toBe(2);
      expect(client?.options.family).toBe(0);
      expect(client?.options.tls).toBeTruthy();
      expect(await service.ping()).toBe("error");
    } finally {
      await service.onModuleDestroy();
    }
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
