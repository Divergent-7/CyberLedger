import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import { Queue } from "bullmq";
import type { Redis } from "ioredis";

import { RedisService } from "../redis/redis.service.js";

export const SOAR_QUEUE_NAME = "cyberledger-soar";
export const AUTO_UNBLOCK_JOB_NAME = "auto-unblock";

export interface AutoUnblockJobData {
  readonly organizationId: string;
  readonly mitigationId: string;
  readonly targetIp: string;
  readonly incidentId: string | null;
}

@Injectable()
export class SoarQueueService implements OnModuleDestroy {
  private readonly logger = new Logger(SoarQueueService.name);
  private connection: Redis | null = null;
  private queue: Queue<AutoUnblockJobData> | null = null;

  constructor(private readonly redis: RedisService) {}

  async scheduleAutoUnblock(data: AutoUnblockJobData, expiresAt: Date): Promise<string | null> {
    const queue = this.getQueue();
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

  private getQueue(): Queue<AutoUnblockJobData> | null {
    if (this.queue) {
      return this.queue;
    }

    const connection = this.redis.createProducerClient();
    if (!connection) {
      return null;
    }

    this.connection = connection;
    this.queue = new Queue<AutoUnblockJobData>(SOAR_QUEUE_NAME, {
      connection,
      skipWaitingForReady: true,
      skipVersionCheck: true,
    });
    this.queue.on("error", (error: Error) => {
      this.logger.warn(`BullMQ SOAR queue error: ${error.message}`);
    });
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
