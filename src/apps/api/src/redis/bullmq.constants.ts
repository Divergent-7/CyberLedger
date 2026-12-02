import type { JobsOptions } from "bullmq";

export const INGEST_QUEUE_NAME = "ingest";
export const INGEST_DLQ_NAME = "ingest-dlq";

export const DEFAULT_INGEST_JOB_OPTIONS: JobsOptions = {
  attempts: 3,
  backoff: {
    type: "exponential",
    delay: 1_000,
  },
  removeOnComplete: {
    count: 1_000,
    age: 3_600,
  },
  removeOnFail: false,
};
