import { Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import { type Job, Worker } from "bullmq";
import type { Redis } from "ioredis";

import { RedisService } from "../redis/redis.service.js";
import { type IngestBatchResult, IngestProcessorService } from "./ingest-processor.service.js";
import { INGEST_QUEUE_NAME } from "./ingest.queue.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

const DEFAULT_WORKER_CONCURRENCY = 5;

function parseWorkerConcurrency(raw: string | undefined): number {
  if (!raw) {
    return DEFAULT_WORKER_CONCURRENCY;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 100) {
    throw new Error(
      `Invalid INGEST_WORKER_CONCURRENCY "${raw}": expected an integer between 1 and 100.`,
    );
  }
  return parsed;
}

@Injectable()
export class IngestWorkerService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(IngestWorkerService.name);
  private connection: Redis | null = null;
  private worker: Worker<IngestBatchJobData, IngestBatchResult> | null = null;

  constructor(
    private readonly redis: RedisService,
    private readonly processor: IngestProcessorService,
  ) {}

  onModuleInit(): void {
    const connection = this.redis.createBlockingClient();
    if (!connection) {
      throw new Error("REDIS_URL is required to start the CyberLedger BullMQ worker process.");
    }

    const concurrency = parseWorkerConcurrency(process.env.INGEST_WORKER_CONCURRENCY);
    this.connection = connection;
    this.worker = new Worker<IngestBatchJobData, IngestBatchResult>(
      INGEST_QUEUE_NAME,
      async (job) => this.processor.processBatch(job.data),
      {
        connection,
        concurrency,
      },
    );

    this.worker.on("completed", (job, result) => {
      this.logger.debug(
        `Processed ingest job ${job.id ?? "unknown"}: inserted=${result.insertedCount} dropped=${result.droppedCount} ips=${result.correlatedIps} incidents=${result.incidentsTouched.length} host=${result.hostId}`,
      );
    });

    this.worker.on("failed", (job, error) => {
      void this.handleFailedJob(job, error);
    });

    this.worker.on("error", (error) => {
      this.logger.warn(`Ingest worker error: ${error.message}`);
    });

    this.logger.log(
      `CyberLedger ingest worker listening on queue "${INGEST_QUEUE_NAME}" (concurrency=${concurrency})`,
    );
  }

  /**
   * A batch's deduplication key outlives a final failure, so a later resend of it would be
   * dropped as a duplicate of a job that never stored anything. Free it after the last attempt.
   */
  async handleFailedJob(job: Job<IngestBatchJobData> | undefined, error: Error): Promise<void> {
    this.logger.error(
      `Ingest job ${job?.id ?? "unknown"} failed (attempt ${job?.attemptsMade ?? 0}): ${error.message}`,
    );
    if (!job || job.attemptsMade < (job.opts.attempts ?? 1)) {
      return;
    }

    try {
      await job.removeDeduplicationKey();
    } catch (releaseError) {
      const message = releaseError instanceof Error ? releaseError.message : String(releaseError);
      this.logger.warn(`Failed to release deduplication key of ingest job ${job.id}: ${message}`);
    }
  }

  async onModuleDestroy(): Promise<void> {
    const worker = this.worker;
    const connection = this.connection;
    this.worker = null;
    this.connection = null;

    if (worker) {
      try {
        await worker.close();
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        this.logger.warn(`Error closing ingest worker: ${message}`);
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
