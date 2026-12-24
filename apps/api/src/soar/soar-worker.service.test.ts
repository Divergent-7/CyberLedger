import { describe, expect, it } from "bun:test";

import type { Job } from "bullmq";

import type { RedisService } from "../redis/redis.service.js";
import type { MitigationsService } from "./mitigations.service.js";
import { SoarWorkerService } from "./soar-worker.service.js";
import {
  AUTO_UNBLOCK_JOB_NAME,
  type AutoUnblockJobData,
  EXPIRE_DUE_BLOCKS_JOB_NAME,
  type SoarJobData,
  type SoarQueueService,
} from "./soar.queue.js";

function createWorker() {
  const calls: string[] = [];
  const mitigations = {
    expireDueBlocks: () => {
      calls.push("expireDueBlocks");
      return Promise.resolve(2);
    },
    processAutoUnblock: (data: AutoUnblockJobData) => {
      calls.push(`processAutoUnblock:${data.mitigationId}`);
      return Promise.resolve(null);
    },
  } as unknown as MitigationsService;
  const worker = new SoarWorkerService({} as RedisService, mitigations, {} as SoarQueueService);
  return { worker, calls };
}

describe("SoarWorkerService", () => {
  it("routes each job to its handler by job name", async () => {
    const { worker, calls } = createWorker();

    expect(
      await worker.process({ name: EXPIRE_DUE_BLOCKS_JOB_NAME, data: {} } as Job<SoarJobData>),
    ).toEqual({ unblocked: 2 });
    expect(
      await worker.process({
        name: AUTO_UNBLOCK_JOB_NAME,
        data: {
          organizationId: "org",
          mitigationId: "m-1",
          targetIp: "203.0.113.45",
          incidentId: null,
        },
      } as Job<SoarJobData>),
    ).toEqual({ unblocked: 0 });
    expect(calls).toEqual(["expireDueBlocks", "processAutoUnblock:m-1"]);
  });

  it("fails jobs with an unknown name instead of guessing", async () => {
    const { worker, calls } = createWorker();

    await expect(worker.process({ name: "mystery", data: {} } as Job<SoarJobData>)).rejects.toThrow(
      'Unknown SOAR job "mystery"',
    );
    expect(calls).toEqual([]);
  });
});
