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
  type ParsedIngestBatch,
} from "./ingest.schema.js";

/**
 * Fluent Bit resends a batch whose response it never received. The same org and body map to the
 * job already queued instead of a second job that double-counts every event. Without a timestamp
 * on every event, two real batches (repeated failed logins, say) can be identical, so those are
 * never deduplicated.
 */
function resendDeduplicationId(
  organizationId: string,
  batch: ParsedIngestBatch,
  body: unknown,
): string | null {
  if (batch.events.some((event) => event.timestamp === null)) {
    return null;
  }
  return `${organizationId}-${createHash("sha256").update(JSON.stringify(body)).digest("hex")}`;
}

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

    const jobId = await this.ingestQueue.enqueueBatch(
      jobData,
      resendDeduplicationId(apiKey.organizationId, parsed, body),
    );

    return {
      status: "accepted",
      job_id: jobId,
      accepted: parsed.events.length,
      received_at: receivedAt,
    };
  }
}
