import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import { Queue } from "bullmq";
import type { Redis } from "ioredis";

import { RedisService, waitForFirstConnect } from "../redis/redis.service.js";

export const SOAR_QUEUE_NAME = "cyberledger-soar";
export const AUTO_UNBLOCK_JOB_NAME = "auto-unblock";
export const EXPIRE_DUE_BLOCKS_JOB_NAME = "expire-due-blocks";
const EXPIRE_DUE_BLOCKS_SCHEDULER_ID = "expire-due-blocks";
// Only a backup for lost auto-unblock jobs. Each run wakes Neon for at least 5 minutes, so a short
// interval would use up the plan's monthly compute.
const EXPIRE_DUE_BLOCKS_EVERY_MS = 6 * 60 * 60_000;

export interface AutoUnblockJobData {
  readonly organizationId: string;
  readonly mitigationId: string;
  readonly targetIp: string;
  readonly incidentId: string | null;
}

export type SoarJobData = AutoUnblockJobData | Record<string, never>;

@Injectable()
export class SoarQueueService implements OnModuleDestroy {
  private readonly logger = new Logger(SoarQueueService.name);
  private connection: Redis | null = null;
  private firstConnect: Promise<void> | null = null;
  private queue: Queue<SoarJobData> | null = null;

  constructor(private readonly redis: RedisService) {}

  async scheduleAutoUnblock(data: AutoUnblockJobData, expiresAt: Date): Promise<string | null> {
    const queue = await this.getQueue();
    if (!queue) {
      this.logger.warn(
        `REDIS_URL is not configured; skipping delayed auto-unblock schedule for mitigation ${data.mitigationId}`,
      );
      return null;
    }

    const delayMs = Math.max(0, expiresAt.getTime() - Date.now());
    const jobId = `unblock-${data.mitigationId}`;

    try {
      const job = await queue.add(AUTO_UNBLOCK_JOB_NAME, data, {
        jobId,
        delay: delayMs,
        attempts: 5,
        backoff: {
          type: "exponential",
          delay: 2_000,
        },
        removeOnComplete: { count: 1_000 },
        removeOnFail: { count: 1_000 },
      });
      return job.id ?? jobId;
    } catch (error) {
      this.logger.warn(
        `Failed to schedule auto-unblock job for mitigation ${data.mitigationId}: ${error instanceof Error ? error.message : String(error)}`,
      );
      return null;
    }
  }

  /**
   * Registers the periodic block-expiry sweep. Upserting one scheduler id is idempotent, so every
   * worker instance can call this at boot and BullMQ still runs one sweep per interval. It uses the
   * worker's connection, which waits for Redis. The producer connection would throw during an
   * outage and end the worker process, ingestion included.
   */
  async scheduleExpirySweep(connection: Redis): Promise<void> {
    const queue = new Queue<SoarJobData>(SOAR_QUEUE_NAME, { connection, skipVersionCheck: true });
    queue.on("error", (error: Error) => {
      this.logger.warn(`BullMQ SOAR queue error: ${error.message}`);
    });
    try {
      await queue.upsertJobScheduler(
        EXPIRE_DUE_BLOCKS_SCHEDULER_ID,
        { every: EXPIRE_DUE_BLOCKS_EVERY_MS },
        {
          name: EXPIRE_DUE_BLOCKS_JOB_NAME,
          data: {},
          opts: { removeOnComplete: { count: 100 }, removeOnFail: { count: 100 } },
        },
      );
    } finally {
      await queue.close();
    }
  }

  private async getQueue(): Promise<Queue<SoarJobData> | null> {
    if (this.queue) {
      await this.firstConnect;
      return this.queue;
    }

    const connection = this.redis.createProducerClient();
    if (!connection) {
      return null;
    }

    this.connection = connection;
    this.firstConnect = waitForFirstConnect(connection);
    this.queue = new Queue<SoarJobData>(SOAR_QUEUE_NAME, {
      connection,
      skipWaitingForReady: true,
      skipVersionCheck: true,
    });
    this.queue.on("error", (error: Error) => {
      this.logger.warn(`BullMQ SOAR queue error: ${error.message}`);
    });
    await this.firstConnect;
    return this.queue;
  }

  async onModuleDestroy(): Promise<void> {
    const queue = this.queue;
    const connection = this.connection;
    this.queue = null;
    this.connection = null;

    if (queue) {
      try {
        await queue.close();
      } catch (error) {
        this.logger.warn(
          `Error closing SOAR queue: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }

    if (connection) {
      try {
        await connection.quit();
      } catch {
        connection.disconnect();
      }
    }
  }
}
