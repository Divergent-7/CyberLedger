import { describe, expect, it } from "bun:test";

import { BadRequestException, ServiceUnavailableException } from "@nestjs/common";

import type { ApiKeyPrefix } from "../auth/api-key.crypto.js";
import type { VerifiedApiKeyAuth } from "../auth/auth.types.js";
import type { RedisService } from "../redis/redis.service.js";
import { IngestController } from "./ingest.controller.js";
import { IngestQueueService } from "./ingest.queue.js";
import {
  type IngestBatchJobData,
  MAX_INGEST_BATCH_SIZE,
  MAX_RAW_MESSAGE_LENGTH,
} from "./ingest.schema.js";

const API_KEY_AUTH: VerifiedApiKeyAuth = {
  keyId: "11111111-1111-4111-8111-111111111111",
  organizationId: "22222222-2222-4222-8222-222222222222",
  keyPrefix: "cl_live_12345678" as ApiKeyPrefix,
};

class RecordingIngestQueue {
  readonly jobs: IngestBatchJobData[] = [];
  readonly deduplicationIds: (string | null)[] = [];

  enqueueBatch(data: IngestBatchJobData, deduplicationId: string | null): Promise<string> {
    this.jobs.push(data);
    this.deduplicationIds.push(deduplicationId);
    return Promise.resolve(`job-${this.jobs.length}`);
  }
}

describe("IngestController & IngestBatchSchema", () => {
  it("validates a batch, derives tenant from ApiKeyAuth, defaults host_key, and enqueues", async () => {
    const queue = new RecordingIngestQueue();
    const controller = new IngestController(queue as unknown as IngestQueueService);

    const response = await controller.ingest(API_KEY_AUTH, {
      hostname: "Prod-Edge-01.internal",
      host_ip: "10.0.1.12",
      os_info: "Ubuntu 24.04 LTS",
      agent_version: "fluent-bit-3.2",
      source_layer: "nginx",
      service_name: "nginx",
      organization_id: "99999999-9999-4999-8999-999999999999",
      events: [
        '203.0.113.45 - - [03/Dec/2026:18:10:00 +0000] "GET / HTTP/1.1" 200 42 "-" "curl/8.5"',
        {
          time: 1_796_321_401_000,
          source_layer: "custom_app",
          service_name: "auth-api",
          msg: "Invalid login",
          clientIp: "203.0.113.45",
        },
      ],
    });

    expect(response.status).toBe("accepted");
    expect(response.job_id).toBe("job-1");
    expect(response.accepted).toBe(2);
    expect(Date.parse(response.received_at)).not.toBeNaN();

    expect(queue.jobs).toHaveLength(1);
    const job = queue.jobs[0];
    expect(job?.organizationId).toBe(API_KEY_AUTH.organizationId);
    expect(job?.apiKeyId).toBe(API_KEY_AUTH.keyId);
    expect(job?.hostname).toBe("Prod-Edge-01.internal");
    expect(job?.hostKey).toBe("prod-edge-01.internal");
    expect(job?.hostIp).toBe("10.0.1.12");
    expect(job?.events[0]?.sourceLayer).toBe("nginx");
    expect(job?.events[0]?.serviceName).toBe("nginx");
    expect(job?.events[1]?.sourceLayer).toBe("custom_app");
    expect(job?.events[1]?.serviceName).toBe("auth-api");
    expect(job?.events[1]?.message).toBe("Invalid login");
    expect(job?.events[1]?.timestamp).toBe(1_796_321_401_000);
  });

  it("gives a resent batch the same deduplication id, scoped to the org", async () => {
    const queue = new RecordingIngestQueue();
    const controller = new IngestController(queue as unknown as IngestQueueService);
    const event = (message: string) => ({ timestamp: "2026-12-03T18:00:00.123456Z", message });
    const batch = {
      hostname: "edge-01",
      source_layer: "nginx",
      events: [event("line one"), event("line two")],
    };
    const otherOrg: VerifiedApiKeyAuth = {
      ...API_KEY_AUTH,
      organizationId: "99999999-9999-4999-8999-999999999999",
    };

    await controller.ingest(API_KEY_AUTH, batch);
    await controller.ingest(API_KEY_AUTH, structuredClone(batch));
    await controller.ingest(API_KEY_AUTH, {
      ...batch,
      events: [event("line one"), event("line three")],
    });
    await controller.ingest(otherOrg, batch);

    const [first, resent, changed, otherOrgId] = queue.deduplicationIds;
    expect(resent).toBe(first);
    expect(changed).not.toBe(first);
    expect(otherOrgId).not.toBe(first);
    // BullMQ ids must not contain ":" or parse as an integer.
    expect(first).toMatch(new RegExp(`^${API_KEY_AUTH.organizationId}-[0-9a-f]{64}$`));
  });

  it("does not treat identical batches as resends when an event has no timestamp", async () => {
    const queue = new RecordingIngestQueue();
    const controller = new IngestController(queue as unknown as IngestQueueService);
    // Two real failed logins from a client that sends no timestamps look byte-identical.
    const batch = {
      hostname: "app-01",
      source_layer: "custom_app",
      events: [
        { timestamp: "2026-12-03T18:00:00Z", message: "Invalid login" },
        { message: "Invalid login" },
      ],
    };

    await controller.ingest(API_KEY_AUTH, batch);
    await controller.ingest(API_KEY_AUTH, structuredClone(batch));

    expect(queue.deduplicationIds).toEqual([null, null]);
  });

  it("supports mixed per-event source_layer without a batch-level source_layer", async () => {
    const queue = new RecordingIngestQueue();
    const controller = new IngestController(queue as unknown as IngestQueueService);

    const response = await controller.ingest(API_KEY_AUTH, {
      hostname: "edge-02",
      host_key: "edge-02-custom",
      events: [
        { source_layer: "firewall", log: "[UFW BLOCK] SRC=203.0.113.9 DST=10.0.0.1 DPT=22" },
        {
          source_layer: "linux_auth",
          message: "sshd[12]: Failed password for root from 203.0.113.9 port 4444",
        },
      ],
    });

    expect(response.accepted).toBe(2);
    expect(queue.jobs[0]?.hostKey).toBe("edge-02-custom");
    expect(queue.jobs[0]?.events.map((e) => e.sourceLayer)).toEqual(["firewall", "linux_auth"]);
  });

  it("rejects malformed batches at the HTTP boundary", async () => {
    const queue = new RecordingIngestQueue();
    const controller = new IngestController(queue as unknown as IngestQueueService);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "",
        source_layer: "nginx",
        events: ["hello"],
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "edge-01",
        source_layer: "nginx",
        events: [],
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "edge-01",
        events: [{ message: "missing source_layer" }],
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "edge-01",
        host_ip: "not-an-ip",
        source_layer: "nginx",
        events: ["hello"],
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "edge-01",
        source_layer: "nginx",
        events: Array.from({ length: MAX_INGEST_BATCH_SIZE + 1 }, () => "line"),
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "edge-01",
        source_layer: "nginx",
        events: ["x".repeat(MAX_RAW_MESSAGE_LENGTH + 1)],
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    expect(queue.jobs).toHaveLength(0);
  });

  it("returns 503 ServiceUnavailableException when Redis queue is unconfigured", async () => {
    const unconfiguredRedis = {
      createProducerClient: () => null,
    } as unknown as RedisService;
    const queueService = new IngestQueueService(unconfiguredRedis);
    const controller = new IngestController(queueService);

    await expect(
      controller.ingest(API_KEY_AUTH, {
        hostname: "edge-01",
        source_layer: "firewall",
        events: ["[UFW BLOCK] SRC=203.0.113.1 DST=10.0.0.1 DPT=22"],
      }),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
  });
});
