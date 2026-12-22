import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import { Redis } from "ioredis";

export type RedisHealthStatus = "ok" | "unconfigured" | "error";

export function validateRedisUrl(redisUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(redisUrl);
  } catch {
    throw new Error("Invalid REDIS_URL: must be a valid redis:// or rediss:// URL.");
  }

  if (parsed.protocol !== "redis:" && parsed.protocol !== "rediss:") {
    throw new Error(
      `Invalid REDIS_URL protocol "${parsed.protocol}": expected redis:// or rediss://.`,
    );
  }

  if (!parsed.hostname) {
    throw new Error("Invalid REDIS_URL: hostname is required.");
  }

  return redisUrl;
}

const PRODUCER_CONNECT_WAIT_MS = 2_000;

/**
 * Settles once a new producer client's first connect succeeds, fails, or takes too long. It never
 * rejects: after a failed connect the next command throws, which is how callers see an outage.
 */
export function waitForFirstConnect(client: Redis): Promise<void> {
  if (client.status === "ready") {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const settle = () => {
      clearTimeout(timer);
      client.off("ready", settle);
      client.off("error", settle);
      client.off("end", settle);
      resolve();
    };
    const timer = setTimeout(settle, PRODUCER_CONNECT_WAIT_MS);
    client.once("ready", settle);
    client.once("error", settle);
    client.once("end", settle);
  });
}

@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private readonly redisUrl: string | null;
  private client: Redis | null = null;

  constructor() {
    const raw = process.env.REDIS_URL?.trim();
    this.redisUrl = raw && raw.length > 0 ? validateRedisUrl(raw) : null;
  }

  isConfigured(): boolean {
    return this.redisUrl !== null;
  }

  createBlockingClient(): Redis | null {
    if (!this.redisUrl) {
      return null;
    }

    const client = new Redis(this.redisUrl, {
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
      connectTimeout: 5_000,
    });
    client.on("error", (error: Error) => {
      this.logger.warn(`Redis blocking client error: ${error.message}`);
    });
    return client;
  }

  /** Commands throw while disconnected, so await `waitForFirstConnect` before the first one. */
  createProducerClient(): Redis | null {
    if (!this.redisUrl) {
      return null;
    }

    const client = new Redis(this.redisUrl, {
      enableOfflineQueue: false,
      enableReadyCheck: false,
      connectTimeout: 5_000,
    });
    client.on("error", (error: Error) => {
      this.logger.warn(`Redis producer client error: ${error.message}`);
    });
    return client;
  }

  getClient(): Redis | null {
    if (!this.redisUrl) {
      return null;
    }

    if (!this.client) {
      const client = new Redis(this.redisUrl, {
        maxRetriesPerRequest: 1,
        enableReadyCheck: false,
        connectTimeout: 3_000,
        commandTimeout: 2_000,
      });
      client.on("error", (error: Error) => {
        this.logger.warn(`Redis client error: ${error.message}`);
      });
      this.client = client;
    }

    return this.client;
  }

  async ping(): Promise<RedisHealthStatus> {
    const client = this.getClient();
    if (!client) {
      return "unconfigured";
    }

    try {
      const response = await client.ping();
      return response === "PONG" ? "ok" : "error";
    } catch (error) {
      this.logger.warn(`Redis ping failed: ${formatError(error)}`);
      return "error";
    }
  }

  async getJson<T>(key: string): Promise<T | null> {
    const client = this.getClient();
    if (!client) {
      return null;
    }

    try {
      const raw = await client.get(key);
      if (raw === null) {
        return null;
      }
      return JSON.parse(raw) as T;
    } catch (error) {
      this.logger.warn(`Redis getJson failed for key "${key}": ${formatError(error)}`);
      return null;
    }
  }

  async setJson(key: string, value: unknown, ttlSeconds: number): Promise<void> {
    const client = this.getClient();
    if (!client) {
      return;
    }

    try {
      await client.set(key, JSON.stringify(value), "EX", ttlSeconds);
    } catch (error) {
      this.logger.warn(`Redis setJson failed for key "${key}": ${formatError(error)}`);
    }
  }

  async setNxEx(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    const client = this.getClient();
    if (!client) {
      return false;
    }

    try {
      const result = await client.set(key, value, "EX", ttlSeconds, "NX");
      return result === "OK";
    } catch (error) {
      this.logger.warn(`Redis setNxEx failed for key "${key}": ${formatError(error)}`);
      return false;
    }
  }

  async del(key: string): Promise<void> {
    const client = this.getClient();
    if (!client) {
      return;
    }

    try {
      await client.del(key);
    } catch (error) {
      this.logger.warn(`Redis del failed for key "${key}": ${formatError(error)}`);
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (!this.client) {
      return;
    }

    const client = this.client;
    this.client = null;
    try {
      await client.quit();
    } catch {
      client.disconnect();
    }
  }
}

function formatError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
