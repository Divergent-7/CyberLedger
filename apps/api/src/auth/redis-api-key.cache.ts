import { Injectable } from "@nestjs/common";

import { RedisService } from "../redis/redis.service.js";
import type { ApiKeyHash, ApiKeyPrefix } from "./api-key.crypto.js";

export const API_KEY_CACHE_TTL_SEC = 60;
export const API_KEY_INVALID_TTL_SEC = 15;
export const API_KEY_TOUCH_TTL_SEC = 300;

export type CachedApiKeyEntry =
  | {
      readonly status: "active";
      readonly keyId: string;
      readonly organizationId: string;
      readonly keyPrefix: ApiKeyPrefix;
    }
  | {
      readonly status: "invalid";
    };

function apiKeyCacheKey(keyHash: ApiKeyHash): string {
  return `apikey:${keyHash}`;
}

function apiKeyTouchKey(keyId: string): string {
  return `apikey:touch:${keyId}`;
}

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
export class RedisApiKeyCache {
  constructor(private readonly redis: RedisService) {}

  async get(keyHash: ApiKeyHash): Promise<CachedApiKeyEntry | null> {
    const raw = await this.redis.getJson<unknown>(apiKeyCacheKey(keyHash));
    return parseCachedApiKeyEntry(raw);
  }

  /**
   * Fills a cache miss without overwriting a newer entry. A lookup that read the row before a
   * revoke committed must not replace the revoke's tombstone.
   */
  async setIfAbsent(
    keyHash: ApiKeyHash,
    entry: CachedApiKeyEntry,
    ttlSeconds: number,
  ): Promise<void> {
    await this.redis.setNxEx(apiKeyCacheKey(keyHash), JSON.stringify(entry), ttlSeconds);
  }

  /** Overwrites any cached entry with a tombstone that outlives in-flight cache fills. */
  async markRevoked(keyHash: ApiKeyHash): Promise<void> {
    const tombstone: CachedApiKeyEntry = { status: "invalid" };
    await this.redis.setJson(apiKeyCacheKey(keyHash), tombstone, API_KEY_CACHE_TTL_SEC);
  }

  async acquireTouchLock(keyId: string): Promise<boolean> {
    return this.redis.setNxEx(apiKeyTouchKey(keyId), "1", API_KEY_TOUCH_TTL_SEC);
  }
}
