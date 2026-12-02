import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import type { ConnectionOptions } from "bullmq";
import { Redis, type RedisOptions as IoRedisOptions } from "ioredis";

import { loadMonorepoEnv } from "../database/env.js";

export type RedisHealthStatus = "ok" | "unconfigured" | "error";

export interface ParsedRedisConnection {
  host: string;
  port: number;
  username?: string;
  password?: string;
  db?: number;
  tls?: { servername: string };
  maxRetriesPerRequest: null;
  enableReadyCheck: false;
}

export function parseRedisConnectionOptions(redisUrl: string): ParsedRedisConnection {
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

  let port = 6379;
  if (parsed.port) {
    const parsedPort = Number(parsed.port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      throw new Error(`Invalid REDIS_URL port "${parsed.port}".`);
    }
    port = parsedPort;
  }

  let db: number | undefined;
  const rawDb = parsed.pathname.replace(/^\/+/, "");
  if (rawDb.length > 0) {
    if (!/^\d+$/.test(rawDb)) {
      throw new Error(`Invalid REDIS_URL database index "${rawDb}".`);
    }
    db = Number(rawDb);
  }

  const options: ParsedRedisConnection = {
    host: parsed.hostname,
    port,
    maxRetriesPerRequest: null,
    enableReadyCheck: false,
  };

  if (parsed.username) {
    options.username = decodeURIComponent(parsed.username);
  }

  if (parsed.password) {
    options.password = decodeURIComponent(parsed.password);
  }

  if (db !== undefined) {
    options.db = db;
  }

  if (parsed.protocol === "rediss:") {
    options.tls = { servername: parsed.hostname };
  }

  return options;
}

@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private readonly redisUrl: string | null;
  private client: Redis | null = null;

  constructor() {
    loadMonorepoEnv("REDIS_URL");
    const raw = process.env.REDIS_URL?.trim();
    this.redisUrl = raw && raw.length > 0 ? raw : null;
  }

  isConfigured(): boolean {
    return this.redisUrl !== null;
  }

  getClient(): Redis | null {
    if (!this.redisUrl) {
      return null;
    }

    if (!this.client) {
      const options: IoRedisOptions = {
        ...parseRedisConnectionOptions(this.redisUrl),
        maxRetriesPerRequest: 1,
        connectTimeout: 3_000,
        commandTimeout: 2_000,
      };
      const client = new Redis(options);
      client.on("error", (error: Error) => {
        this.logger.warn(`Redis client error: ${error.message}`);
      });
      this.client = client;
    }

    return this.client;
  }

  getBullMqConnection(): ConnectionOptions {
    if (!this.redisUrl) {
      throw new Error("REDIS_URL is not set. Configure REDIS_URL before using BullMQ queues.");
    }

    return parseRedisConnectionOptions(this.redisUrl);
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
