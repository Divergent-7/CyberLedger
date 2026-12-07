import { describe, expect, it } from "bun:test";

import type { RedisService } from "../redis/redis.service.js";
import { RedisThrottlerStorage } from "./redis-throttler.storage.js";

describe("RedisThrottlerStorage", () => {
  it("tracks hits and blocks in memory when Redis is unconfigured", async () => {
    const redis = { getClient: () => null } as unknown as RedisService;
    const storage = new RedisThrottlerStorage(redis);

    const first = await storage.increment("ip-1", 60_000, 2, 30_000, "default");
    expect(first.totalHits).toBe(1);
    expect(first.isBlocked).toBe(false);

    const second = await storage.increment("ip-1", 60_000, 2, 30_000, "default");
    expect(second.totalHits).toBe(2);
    expect(second.isBlocked).toBe(false);

    const third = await storage.increment("ip-1", 60_000, 2, 30_000, "default");
    expect(third.totalHits).toBe(3);
    expect(third.isBlocked).toBe(true);
    expect(third.timeToBlockExpire).toBeGreaterThan(0);
  });

  it("uses Redis atomic eval when Redis client is available", async () => {
    let evalCalls = 0;
    const fakeClient = {
      pttl: () => Promise.resolve(-2),
      eval: () => {
        evalCalls += 1;
        return Promise.resolve([evalCalls, 59_000]);
      },
      psetex: () => Promise.resolve("OK"),
    };
    const redis = { getClient: () => fakeClient } as unknown as RedisService;
    const storage = new RedisThrottlerStorage(redis);

    const rec = await storage.increment("ip-2", 60_000, 5, 0, "default");
    expect(rec).toEqual({
      totalHits: 1,
      timeToExpire: 59,
      isBlocked: false,
      timeToBlockExpire: 0,
    });
  });
});
