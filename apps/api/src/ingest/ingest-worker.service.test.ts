import { describe, expect, it } from "bun:test";

import type { Job } from "bullmq";

import type { RedisService } from "../redis/redis.service.js";
import type { IngestProcessorService } from "./ingest-processor.service.js";
import { IngestWorkerService } from "./ingest-worker.service.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

function failedJob(attemptsMade: number) {
  const released: boolean[] = [];
  const job = {
    id: "42",
    attemptsMade,
    opts: { attempts: 5 },
    removeDeduplicationKey: () => {
      released.push(true);
      return Promise.resolve(true);
    },
  } as unknown as Job<IngestBatchJobData>;
  return { job, released };
}

describe("IngestWorkerService", () => {
  const worker = new IngestWorkerService({} as RedisService, {} as IngestProcessorService);

  it("frees the batch's deduplication id after its last attempt fails, so a resend is processed", async () => {
    const { job, released } = failedJob(5);

    await worker.handleFailedJob(job, new Error("database unavailable"));

    expect(released).toEqual([true]);
  });

  it("keeps the deduplication id while retries remain", async () => {
    const { job, released } = failedJob(2);

    await worker.handleFailedJob(job, new Error("database unavailable"));

    expect(released).toEqual([]);
  });
});
