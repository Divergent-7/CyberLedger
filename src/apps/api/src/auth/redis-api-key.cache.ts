import { Injectable } from "@nestjs/common";

import { RedisService } from "../redis/redis.service.js";
import type { ApiKeyHash, ApiKeyPrefix } from "./api-key.crypto.js";
import {
  API_KEY_TOUCH_TTL_SEC,
  type ApiKeyCache,
  apiKeyCacheKey,
  apiKeyTouchKey,
  type CachedApiKeyEntry,
} from "./auth.types.js";

function parseCachedApiKeyEntry(raw: unknown): CachedApiKeyEntry | null {
  if (typeof raw !== "object" || raw === null || !("status" in raw)) {
    return null;
  }

  const candidate = raw as Record<string, unknown>;
  if (candidate.status === "invalid") {
    return { status: "invalid" };
  }

  if (
    candidate.status === "active" &&
    typeof candidate.keyId === "string" &&
    typeof candidate.organizationId === "string" &&
    typeof candidate.keyPrefix === "string"
  ) {
    return {
      status: "active",
      keyId: candidate.keyId,
      organizationId: candidate.organizationId,
      keyPrefix: candidate.keyPrefix as ApiKeyPrefix,
    };
  }

  return null;
}

@Injectable()
export class RedisApiKeyCache implements ApiKeyCache {
  constructor(private readonly redis: RedisService) {}

  async get(keyHash: ApiKeyHash): Promise<CachedApiKeyEntry | null> {
    const raw = await this.redis.getJson<unknown>(apiKeyCacheKey(keyHash));
    return parseCachedApiKeyEntry(raw);
  }

  async set(keyHash: ApiKeyHash, entry: CachedApiKeyEntry, ttlSeconds: number): Promise<void> {
    await this.redis.setJson(apiKeyCacheKey(keyHash), entry, ttlSeconds);
  }

  async del(keyHash: ApiKeyHash): Promise<void> {
    await this.redis.del(apiKeyCacheKey(keyHash));
  }

  async acquireTouchLock(keyId: string): Promise<boolean> {
    return this.redis.setNxEx(apiKeyTouchKey(keyId), "1", API_KEY_TOUCH_TTL_SEC);
  }
}
