import { Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from "@nestjs/common";
import { type Job, Worker } from "bullmq";
import type { Redis } from "ioredis";

import { RedisService } from "../redis/redis.service.js";
import { MitigationsService } from "./mitigations.service.js";
import {
  AUTO_UNBLOCK_JOB_NAME,
  type AutoUnblockJobData,
  EXPIRE_DUE_BLOCKS_JOB_NAME,
  SOAR_QUEUE_NAME,
  type SoarJobData,
  SoarQueueService,
} from "./soar.queue.js";

interface SoarJobResult {
  readonly unblocked: number;
}

@Injectable()
export class SoarWorkerService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(SoarWorkerService.name);
  private connection: Redis | null = null;
  private worker: Worker<SoarJobData, SoarJobResult> | null = null;

  constructor(
    private readonly redis: RedisService,
    private readonly mitigations: MitigationsService,
    private readonly soarQueue: SoarQueueService,
  ) {}

  async process(job: Job<SoarJobData>): Promise<SoarJobResult> {
    switch (job.name) {
      case EXPIRE_DUE_BLOCKS_JOB_NAME:
        return { unblocked: await this.mitigations.expireDueBlocks(new Date()) };
      case AUTO_UNBLOCK_JOB_NAME: {
        const result = await this.mitigations.processAutoUnblock(job.data as AutoUnblockJobData);
        return { unblocked: result === null ? 0 : 1 };
      }
      default:
        throw new Error(`Unknown SOAR job "${job.name}"`);
    }
  }

  async onModuleInit(): Promise<void> {
    const connection = this.redis.createBlockingClient();
    if (!connection) {
      throw new Error("REDIS_URL is required to start the CyberLedger SOAR worker process.");
    }

    this.connection = connection;
    this.worker = new Worker<SoarJobData, SoarJobResult>(
      SOAR_QUEUE_NAME,
      (job) => this.process(job),
      {
        connection,
        concurrency: 5,
      },
    );

    this.worker.on("completed", (job, result) => {
      this.logger.debug(
        `Processed SOAR ${job.name} job ${job.id ?? "unknown"}: unblocked=${result.unblocked}`,
      );
    });

    this.worker.on("failed", (job, error) => {
      this.logger.error(
        `SOAR job ${job?.id ?? "unknown"} failed (attempt ${job?.attemptsMade ?? 0}): ${error.message}`,
      );
    });

    this.worker.on("error", (error) => {
      this.logger.warn(`SOAR worker error: ${error.message}`);
    });

    await this.soarQueue.scheduleExpirySweep(connection);
    this.logger.log(`CyberLedger SOAR worker listening on queue "${SOAR_QUEUE_NAME}"`);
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
        this.logger.warn(
          `Error closing SOAR worker: ${error instanceof Error ? error.message : String(error)}`,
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
