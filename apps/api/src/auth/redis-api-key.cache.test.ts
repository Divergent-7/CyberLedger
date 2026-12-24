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

  const redis = {
    getJson: (key: string) => Promise.resolve(store.get(key)?.value ?? null),
    setJson: (key: string, value: unknown, ttlSeconds: number) => {
      store.set(key, { value, ttlSeconds });
      return Promise.resolve();
    },
    setNxEx: (key: string, value: string, ttlSeconds: number) => {
      if (store.has(key)) {
        return Promise.resolve(false);
      }
      // RedisService.getJson parses what setNxEx stored.
      store.set(key, { value: JSON.parse(value) as unknown, ttlSeconds });
      return Promise.resolve(true);
    },
  } as unknown as RedisService;

  return { redis, store };
}

describe("RedisApiKeyCache", () => {
  it("fills misses under apikey:{hash} and lets a revoke tombstone win over later fills", async () => {
    const { redis, store } = createFakeRedis();
    const cache = new RedisApiKeyCache(redis);
    const generated = generateApiKey();
    const active = {
      status: "active",
      keyId: "key-1",
      organizationId: "org-1",
      keyPrefix: generated.keyPrefix,
    } as const;

    await cache.setIfAbsent(generated.keyHash, active, API_KEY_CACHE_TTL_SEC);
    expect(store.get(`apikey:${generated.keyHash}`)?.ttlSeconds).toBe(API_KEY_CACHE_TTL_SEC);
    expect(await cache.get(generated.keyHash)).toEqual(active);

    await cache.markRevoked(generated.keyHash);
    expect(await cache.get(generated.keyHash)).toEqual({ status: "invalid" });
    expect(store.get(`apikey:${generated.keyHash}`)?.ttlSeconds).toBe(API_KEY_CACHE_TTL_SEC);

    await cache.setIfAbsent(generated.keyHash, active, API_KEY_CACHE_TTL_SEC);
    expect(await cache.get(generated.keyHash)).toEqual({ status: "invalid" });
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
    const { redis, store } = createFakeRedis();
    const cache = new RedisApiKeyCache(redis);

    expect(await cache.acquireTouchLock("key-1")).toBe(true);
    expect(await cache.acquireTouchLock("key-1")).toBe(false);
    expect(store.get("apikey:touch:key-1")?.ttlSeconds).toBe(API_KEY_TOUCH_TTL_SEC);
  });
});
