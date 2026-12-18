import {
  Injectable,
  Logger,
  type OnModuleDestroy,
  ServiceUnavailableException,
} from "@nestjs/common";
import { Queue } from "bullmq";
import type { Redis } from "ioredis";

import { RedisService } from "../redis/redis.service.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

export const INGEST_QUEUE_NAME = "cyberledger-ingest";
export const INGEST_JOB_NAME = "ingest-batch";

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
  private queue: Queue<IngestBatchJobData> | null = null;

  constructor(private readonly redis: RedisService) {}

  private getQueue(): Queue<IngestBatchJobData> | null {
    if (this.queue) {
      return this.queue;
    }

    const connection = this.redis.createProducerClient();
    if (!connection) {
      return null;
    }

    this.connection = connection;
    this.queue = new Queue<IngestBatchJobData>(INGEST_QUEUE_NAME, {
      connection,
      skipWaitingForReady: true,
      skipVersionCheck: true,
      defaultJobOptions: INGEST_DEFAULT_JOB_OPTIONS,
    });
    this.queue.on("error", (error: Error) => {
      this.logger.warn(`Ingest queue error: ${error.message}`);
    });
    return this.queue;
  }

  async enqueueBatch(data: IngestBatchJobData): Promise<string> {
    const queue = this.getQueue();
    if (!queue) {
      throw new ServiceUnavailableException("Ingestion queue is unavailable");
    }

    try {
      const job = await queue.add(INGEST_JOB_NAME, data);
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
