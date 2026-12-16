import { describe, expect, it } from "bun:test";

import type { RedisService } from "../redis/redis.service.js";
import { generateApiKey } from "./api-key.crypto.js";
import {
  API_KEY_CACHE_TTL_SEC,
  API_KEY_TOUCH_TTL_SEC,
  RedisApiKeyCache,
} from "./redis-api-key.cache.js";

function createFakeRedis() {
  const store = new Map<string, { value: unknown; ttlSeconds: number }>();
  const locks = new Map<string, number>();

  const redis = {
    getJson: (key: string) => Promise.resolve(store.get(key)?.value ?? null),
    setJson: (key: string, value: unknown, ttlSeconds: number) => {
      store.set(key, { value, ttlSeconds });
      return Promise.resolve();
    },
    del: (key: string) => {
      store.delete(key);
      return Promise.resolve();
    },
    setNxEx: (key: string, _value: string, ttlSeconds: number) => {
      if (locks.has(key)) {
        return Promise.resolve(false);
      }
      locks.set(key, ttlSeconds);
      return Promise.resolve(true);
    },
  } as unknown as RedisService;

  return { redis, store, locks };
}

describe("RedisApiKeyCache", () => {
  it("stores, reads, and evicts active and invalid entries under apikey:{hash}", async () => {
    const { redis, store } = createFakeRedis();
    const cache = new RedisApiKeyCache(redis);
    const generated = generateApiKey();

    await cache.set(
      generated.keyHash,
      {
        status: "active",
        keyId: "key-1",
        organizationId: "org-1",
        keyPrefix: generated.keyPrefix,
      },
      API_KEY_CACHE_TTL_SEC,
    );

    expect(store.has(`apikey:${generated.keyHash}`)).toBe(true);
    expect(await cache.get(generated.keyHash)).toEqual({
      status: "active",
      keyId: "key-1",
      organizationId: "org-1",
      keyPrefix: generated.keyPrefix,
    });

    await cache.set(generated.keyHash, { status: "invalid" }, 15);
    expect(await cache.get(generated.keyHash)).toEqual({ status: "invalid" });

    await cache.del(generated.keyHash);
    expect(await cache.get(generated.keyHash)).toBeNull();
  });

  it("ignores corrupted or unknown cached JSON payloads", async () => {
    const { redis, store } = createFakeRedis();
    const cache = new RedisApiKeyCache(redis);
    const generated = generateApiKey();
    const key = `apikey:${generated.keyHash}`;

    const malformedPayloads = [
      "not-an-object",
      null,
      {},
      { status: "unknown" },
      { status: "active", keyId: "k1" },
      { status: "active", keyId: 123, organizationId: "o1", keyPrefix: "cl_live_12345678" },
    ];

    for (const payload of malformedPayloads) {
      store.set(key, { value: payload, ttlSeconds: 60 });
      expect(await cache.get(generated.keyHash)).toBeNull();
    }
  });

  it("acquires a single touch lock per keyId with the configured TTL", async () => {
    const { redis, locks } = createFakeRedis();
    const cache = new RedisApiKeyCache(redis);

    expect(await cache.acquireTouchLock("key-1")).toBe(true);
    expect(await cache.acquireTouchLock("key-1")).toBe(false);
    expect(locks.get("apikey:touch:key-1")).toBe(API_KEY_TOUCH_TTL_SEC);
  });
});
