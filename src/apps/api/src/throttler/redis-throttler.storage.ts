import { Injectable, Logger } from "@nestjs/common";
import type { ThrottlerStorage } from "@nestjs/throttler";

import { RedisService } from "../redis/redis.service.js";

interface ThrottlerStorageRecord {
  totalHits: number;
  timeToExpire: number;
  isBlocked: boolean;
  timeToBlockExpire: number;
}

interface MemoryThrottleEntry {
  hits: number;
  expiresAtMs: number;
  blockedUntilMs: number;
}

const INCREMENT_SCRIPT = `
local hits = redis.call("INCR", KEYS[1])
if hits == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
local pttl = redis.call("PTTL", KEYS[1])
if pttl < 0 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
  pttl = tonumber(ARGV[1])
end
return { hits, pttl }
`;

@Injectable()
export class RedisThrottlerStorage implements ThrottlerStorage {
  private readonly logger = new Logger(RedisThrottlerStorage.name);
  private readonly memoryFallback = new Map<string, MemoryThrottleEntry>();

  constructor(private readonly redis: RedisService) {}

  async increment(
    key: string,
    ttl: number,
    limit: number,
    blockDuration: number,
    throttlerName: string,
  ): Promise<ThrottlerStorageRecord> {
    const client = this.redis.getClient();
    const scopedKey = `throttle:${throttlerName}:${key}`;
    const blockKey = `throttle:${throttlerName}:block:${key}`;

    if (client) {
      try {
        const blockedPttl = await client.pttl(blockKey);
        if (blockedPttl > 0) {
          return {
            totalHits: limit + 1,
            timeToExpire: Math.ceil(ttl / 1000),
            isBlocked: true,
            timeToBlockExpire: Math.ceil(blockedPttl / 1000),
          };
        }

        const result = (await client.eval(INCREMENT_SCRIPT, 1, scopedKey, String(ttl))) as [
          number,
          number,
        ];
        const totalHits = Number(result[0] ?? 1);
        const remainingMs = Math.max(0, Number(result[1] ?? ttl));

        let isBlocked = false;
        let timeToBlockExpire = 0;
        if (totalHits > limit && blockDuration > 0) {
          await client.psetex(blockKey, blockDuration, "1");
          isBlocked = true;
          timeToBlockExpire = Math.ceil(blockDuration / 1000);
        }

        return {
          totalHits,
          timeToExpire: Math.ceil(remainingMs / 1000),
          isBlocked,
          timeToBlockExpire,
        };
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        this.logger.warn(`Redis throttler fallback activated: ${message}`);
      }
    }

    return this.incrementInMemory(scopedKey, ttl, limit, blockDuration);
  }

  private incrementInMemory(
    scopedKey: string,
    ttl: number,
    limit: number,
    blockDuration: number,
  ): ThrottlerStorageRecord {
    const now = Date.now();
    const existing = this.memoryFallback.get(scopedKey);

    if (existing && existing.blockedUntilMs > now) {
      return {
        totalHits: existing.hits,
        timeToExpire: Math.ceil(Math.max(0, existing.expiresAtMs - now) / 1000),
        isBlocked: true,
        timeToBlockExpire: Math.ceil((existing.blockedUntilMs - now) / 1000),
      };
    }

    let entry: MemoryThrottleEntry;
    if (!existing || existing.expiresAtMs <= now) {
      entry = { hits: 1, expiresAtMs: now + ttl, blockedUntilMs: 0 };
      this.memoryFallback.set(scopedKey, entry);
    } else {
      existing.hits += 1;
      entry = existing;
    }

    let isBlocked = false;
    let timeToBlockExpire = 0;
    if (entry.hits > limit && blockDuration > 0) {
      entry.blockedUntilMs = now + blockDuration;
      isBlocked = true;
      timeToBlockExpire = Math.ceil(blockDuration / 1000);
    }

    if (this.memoryFallback.size > 10_000) {
      for (const [k, v] of this.memoryFallback) {
        if (v.expiresAtMs <= now && v.blockedUntilMs <= now) {
          this.memoryFallback.delete(k);
        }
      }
    }

    return {
      totalHits: entry.hits,
      timeToExpire: Math.ceil(Math.max(0, entry.expiresAtMs - now) / 1000),
      isBlocked,
      timeToBlockExpire,
    };
  }
}
