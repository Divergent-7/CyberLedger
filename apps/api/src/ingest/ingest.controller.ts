import { createHash } from "node:crypto";

import { Body, Controller, HttpCode, HttpStatus, Post, UseGuards } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";

import { ApiKeyGuard } from "../auth/api-key.guard.js";
import { CurrentApiKey } from "../auth/auth.decorators.js";
import type { VerifiedApiKeyAuth } from "../auth/auth.types.js";
import { parseOrThrowBadRequest } from "../common/validation.js";
import { IngestQueueService } from "./ingest.queue.js";
import {
  type IngestAcceptedResponse,
  type IngestBatchJobData,
  IngestBatchSchema,
} from "./ingest.schema.js";

@Controller("api/v1/ingest")
@UseGuards(ApiKeyGuard)
export class IngestController {
  constructor(private readonly ingestQueue: IngestQueueService) {}

  @Post()
  @Throttle({ default: { limit: 300, ttl: 60_000 } })
  @HttpCode(HttpStatus.ACCEPTED)
  async ingest(
    @CurrentApiKey() apiKey: VerifiedApiKeyAuth,
    @Body() body: unknown,
  ): Promise<IngestAcceptedResponse> {
    const parsed = parseOrThrowBadRequest(IngestBatchSchema, body);
    const receivedAt = new Date().toISOString();

    const jobData: IngestBatchJobData = {
      ...parsed,
      organizationId: apiKey.organizationId,
      apiKeyId: apiKey.keyId,
      receivedAt,
    };

    // Fluent Bit resends a batch whose response it never received. The same org and body map
    // to the job already queued instead of a second job that double-counts every event.
    const bodyHash = createHash("sha256").update(JSON.stringify(body)).digest("hex");
    const jobId = await this.ingestQueue.enqueueBatch(
      jobData,
      `${apiKey.organizationId}-${bodyHash}`,
    );

    return {
      status: "accepted",
      job_id: jobId,
      accepted: parsed.events.length,
      received_at: receivedAt,
    };
  }
}
