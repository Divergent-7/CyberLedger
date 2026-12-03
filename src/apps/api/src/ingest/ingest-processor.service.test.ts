import { describe, expect, it } from "bun:test";

import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { IngestProcessorService } from "./ingest-processor.service.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function createProcessorHarness(settingsRow?: {
  customFieldMappings: schema.CustomFieldMappings;
  noiseFilterEnabled: boolean;
  noiseFilterRules: schema.NoiseFilterRules;
}) {
  const queries: RecordedQuery[] = [];

  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });

      if (queryConfig.text.startsWith('select "custom_field_mappings"')) {
        if (!settingsRow) {
          return Promise.resolve({ rows: [], fields: [] });
        }
        return Promise.resolve({
          rows: [
            [
              settingsRow.customFieldMappings,
              settingsRow.noiseFilterEnabled,
              settingsRow.noiseFilterRules,
            ],
          ],
          fields: [],
        });
      }

      if (queryConfig.text.startsWith('insert into "hosts"')) {
        return Promise.resolve({ rows: [[HOST_ID]], fields: [] });
      }

      if (queryConfig.text.startsWith('insert into "normalized_logs"')) {
        return Promise.resolve({ rows: [], fields: [] });
      }

      return Promise.resolve({ rows: [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  return { database, queries };
}

describe("IngestProcessorService", () => {
  it("loads org settings, filters noise, upserts host atomically, and bulk-inserts surviving logs", async () => {
    const { database, queries } = createProcessorHarness({
      customFieldMappings: { src_ip: ["meta.edgeIp"] },
      noiseFilterEnabled: true,
      noiseFilterRules: {},
    });
    const processor = new IngestProcessorService(database);

    const jobData: IngestBatchJobData = {
      organizationId: ORG_ID,
      apiKeyId: "11111111-1111-4111-8111-111111111111",
      receivedAt: "2026-12-03T18:10:00.000Z",
      hostKey: "prod-edge-01",
      hostname: "prod-edge-01.internal",
      hostIp: "10.0.1.12",
      osInfo: "Ubuntu 24.04 LTS",
      agentVersion: "fluent-bit-3.2",
      events: [
        // Benign static asset -> dropped by default noise filter
        {
          sourceLayer: "nginx",
          serviceName: "nginx",
          timestamp: "2026-12-03T18:10:01.000Z",
          message:
            '203.0.113.10 - - [03/Dec/2026:18:10:01 +0000] "GET /assets/main.js HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
          rawData: null,
        },
        // Suspicious 401 login -> kept
        {
          sourceLayer: "nginx",
          serviceName: "nginx",
          timestamp: "2026-12-03T18:10:02.000Z",
          message:
            '203.0.113.45 - - [03/Dec/2026:18:10:02 +0000] "POST /api/login HTTP/1.1" 401 128 "-" "curl/8.5"',
          rawData: null,
        },
        // Custom app log using org's customFieldMappings -> kept
        {
          sourceLayer: "custom_app",
          serviceName: "billing-api",
          timestamp: "2026-12-03T18:10:05.000Z",
          message: "Card verification failed",
          rawData: {
            level: 40,
            meta: { edgeIp: "198.51.100.22" },
          },
        },
      ],
    };

    const result = await processor.processBatch(jobData);

    expect(result).toEqual({
      hostId: HOST_ID,
      receivedCount: 3,
      droppedCount: 1,
      insertedCount: 2,
    });

    expect(queries).toHaveLength(3);

    // 1. Settings lookup scoped to organization
    expect(queries[0]?.text).toContain('from "organization_settings"');
    expect(queries[0]?.values).toEqual([ORG_ID, 1]);

    // 2. Single atomic host upsert
    const hostUpsert = queries[1];
    expect(hostUpsert?.text).toContain('insert into "hosts"');
    expect(hostUpsert?.text).toContain('on conflict ("organization_id","host_key") do update');
    expect(hostUpsert?.text).toContain("COALESCE(EXCLUDED.ip_address");
    expect(hostUpsert?.text).toContain("GREATEST(COALESCE(");
    expect(hostUpsert?.text).toContain('returning "id"');

    // 3. Single bulk insert into normalized_logs for the 2 surviving events
    const logsInsert = queries[2];
    expect(logsInsert?.text).toContain('insert into "normalized_logs"');
    expect(logsInsert?.values).toContain("203.0.113.45");
    expect(logsInsert?.values).toContain("198.51.100.22");
    expect(logsInsert?.values).toContain(HOST_ID);
    expect(logsInsert?.values).not.toContain("/assets/main.js");
  });

  it("still upserts host and skips normalized_logs insert when all events are filtered as noise", async () => {
    const { database, queries } = createProcessorHarness();
    const processor = new IngestProcessorService(database);

    const result = await processor.processBatch({
      organizationId: ORG_ID,
      apiKeyId: "11111111-1111-4111-8111-111111111111",
      receivedAt: "2026-12-03T18:10:00.000Z",
      hostKey: "prod-edge-02",
      hostname: "prod-edge-02",
      hostIp: null,
      osInfo: null,
      agentVersion: null,
      events: [
        {
          sourceLayer: "nginx",
          serviceName: "nginx",
          timestamp: null,
          message:
            '10.0.0.1 - - [03/Dec/2026:18:10:00 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe"',
          rawData: null,
        },
      ],
    });

    expect(result).toEqual({
      hostId: HOST_ID,
      receivedCount: 1,
      droppedCount: 1,
      insertedCount: 0,
    });
    expect(queries).toHaveLength(2);
    expect(queries[1]?.text).toContain('insert into "hosts"');
  });
});
