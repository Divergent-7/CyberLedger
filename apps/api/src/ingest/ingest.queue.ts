import {
  Injectable,
  Logger,
  type OnModuleDestroy,
  ServiceUnavailableException,
} from "@nestjs/common";
import { Queue } from "bullmq";
import type { Redis } from "ioredis";

import { RedisService, waitForFirstConnect } from "../redis/redis.service.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

export const INGEST_QUEUE_NAME = "cyberledger-ingest";
export const INGEST_JOB_NAME = "ingest-batch";
/** How long an identical batch from the same org is treated as a resend. */
export const INGEST_DEDUPLICATION_TTL_MS = 10 * 60_000;

export const INGEST_DEFAULT_JOB_OPTIONS = {
  attempts: 5,
  backoff: {
    type: "exponential" as const,
    delay: 1_000,
  },
  removeOnComplete: {
    count: 1_000,
  },
  removeOnFail: {
    count: 5_000,
  },
};

@Injectable()
export class IngestQueueService implements OnModuleDestroy {
  private readonly logger = new Logger(IngestQueueService.name);
  private connection: Redis | null = null;
  private firstConnect: Promise<void> | null = null;
  private queue: Queue<IngestBatchJobData> | null = null;

  constructor(private readonly redis: RedisService) {}

  private async getQueue(): Promise<Queue<IngestBatchJobData> | null> {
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
    this.queue = new Queue<IngestBatchJobData>(INGEST_QUEUE_NAME, {
      connection,
      skipWaitingForReady: true,
      skipVersionCheck: true,
      defaultJobOptions: INGEST_DEFAULT_JOB_OPTIONS,
    });
    this.queue.on("error", (error: Error) => {
      this.logger.warn(`Ingest queue error: ${error.message}`);
    });
    await this.firstConnect;
    return this.queue;
  }

  /**
   * `null` always enqueues. `deduplicationId` must not contain ":" or be an integer (BullMQ id rules). With a TTL the
   * key outlives job completion and retention trimming, so a late resend is still dropped.
   */
  async enqueueBatch(data: IngestBatchJobData, deduplicationId: string | null): Promise<string> {
    const queue = await this.getQueue();
    if (!queue) {
      throw new ServiceUnavailableException("Ingestion queue is unavailable");
    }

    try {
      const job = await queue.add(
        INGEST_JOB_NAME,
        data,
        deduplicationId === null
          ? undefined
          : { deduplication: { id: deduplicationId, ttl: INGEST_DEDUPLICATION_TTL_MS } },
      );
      return job.id ?? "queued";
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.error(`Failed to enqueue ingest batch: ${message}`);
      throw new ServiceUnavailableException("Failed to enqueue ingestion batch");
    }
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
        const message = error instanceof Error ? error.message : String(error);
        this.logger.warn(`Error closing ingest queue: ${message}`);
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
