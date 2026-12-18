import { describe, expect, it } from "bun:test";

import { AiTriageService } from "../correlation/ai-triage.service.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import type * as schema from "../database/schema.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { HostsService } from "../hosts/hosts.service.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { LogsService } from "../logs/logs.service.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import type { RealtimeEvent } from "../realtime/realtime.events.js";
import type { RedisService } from "../redis/redis.service.js";
import { SettingsService } from "../settings/settings.service.js";
import type { AutoBlockInput, MitigationsService } from "../soar/mitigations.service.js";
import { IngestProcessorService } from "./ingest-processor.service.js";
import type { IngestBatchJobData } from "./ingest.schema.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";
const INCIDENT_ID = "019a4f30-7c1b-7000-8000-000000000099";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function makeIncidentTuple(
  attackerIp: string,
  riskScore = 92,
  status: schema.IncidentStatus = "open",
): unknown[] {
  const now = new Date("2026-12-03T18:10:05.000Z");
  return [
    INCIDENT_ID,
    ORG_ID,
    attackerIp,
    status,
    riskScore,
    riskScore >= 85 ? "critical" : "high",
    ["firewall", "nginx", "linux_auth"],
    ["TA0043", "TA0006", "TA0001"],
    ["T1595", "T1110", "T1190"],
    `Multi-layer attack activity from ${attackerIp}`,
    "Storyline",
    ["Block IP"],
    [],
    4,
    now,
    now,
    null,
    null,
    now,
    now,
  ];
}

function createProcessorHarness(
  options: {
    settingsRow?: {
      customFieldMappings: schema.CustomFieldMappings;
      noiseFilterEnabled: boolean;
      noiseFilterRules: schema.NoiseFilterRules;
      autoBlockEnabled: boolean;
      autoBlockThreshold: number;
      defaultBlockDurationMin: number;
    };
    insertedLogRows?: Array<[string, string | null]>;
    incidentRiskScore?: number;
    existingIncidentStatus?: schema.IncidentStatus;
  } = {},
) {
  const queries: RecordedQuery[] = [];
  const autoBlocks: AutoBlockInput[] = [];
  const publishedEvents: RealtimeEvent[] = [];

  const database = createTestDatabaseService((text, values) => {
    queries.push({ text, values });

    if (text.includes('from "organization_settings"')) {
      if (!options.settingsRow) {
        return [];
      }
      const now = new Date("2026-12-03T18:00:00.000Z");
      return [
        [
          ORG_ID,
          options.settingsRow.autoBlockEnabled,
          options.settingsRow.autoBlockThreshold,
          options.settingsRow.defaultBlockDurationMin,
          options.settingsRow.customFieldMappings,
          options.settingsRow.noiseFilterEnabled,
          options.settingsRow.noiseFilterRules,
          now,
          now,
        ],
      ];
    }

    if (text.startsWith('insert into "hosts"')) {
      return [[HOST_ID]];
    }

    if (text.startsWith('insert into "normalized_logs"')) {
      return options.insertedLogRows ?? [];
    }

    if (options.existingIncidentStatus) {
      const existing = makeIncidentTuple(
        "203.0.113.45",
        options.incidentRiskScore ?? 92,
        options.existingIncidentStatus,
      );
      if (text.startsWith("select") && text.includes('from "incidents"')) {
        return [existing];
      }
      if (text.startsWith('update "incidents"')) {
        return [existing];
      }
    }

    if (text.startsWith('insert into "incidents"')) {
      return [makeIncidentTuple("203.0.113.45", options.incidentRiskScore ?? 92)];
    }

    return [];
  });
  const unconfiguredRedis = {
    getClient: () => null,
    createBlockingClient: () => null,
  } as unknown as RedisService;
  const realtimeBus = new RealtimeBusService(unconfiguredRedis);
  realtimeBus.subscribe((event) => {
    publishedEvents.push(event);
  });

  const settings = new SettingsService(database);
  const hosts = new HostsService(database);
  const logs = new LogsService(database);
  const ipProfiles = new IpProfileService(unconfiguredRedis);
  const aiTriage = new AiTriageService();
  const incidents = new IncidentsService(database, logs, ipProfiles, realtimeBus);
  const mitigations = {
    triggerAutoBlock: (input: AutoBlockInput) => {
      autoBlocks.push(input);
      return Promise.resolve({
        blocked: true as const,
        mitigation: {} as schema.MitigationRow,
        deliveries: [],
      });
    },
  } as unknown as MitigationsService;

  const processor = new IngestProcessorService(
    settings,
    hosts,
    logs,
    ipProfiles,
    aiTriage,
    incidents,
    mitigations,
    realtimeBus,
  );

  return { processor, queries, autoBlocks, publishedEvents };
}

describe("IngestProcessorService", () => {
  it("loads org settings, filters noise, upserts host, correlates incidents, publishes realtime update, and triggers auto-SOAR at threshold", async () => {
    const { processor, queries, autoBlocks, publishedEvents } = createProcessorHarness({
      settingsRow: {
        customFieldMappings: { src_ip: ["meta.edgeIp"] },
        noiseFilterEnabled: true,
        noiseFilterRules: {},
        autoBlockEnabled: true,
        autoBlockThreshold: 90,
        defaultBlockDurationMin: 60,
      },
      insertedLogRows: [
        ["019a4f30-7c1b-7000-8000-000000000201", "203.0.113.45"],
        ["019a4f30-7c1b-7000-8000-000000000202", "203.0.113.45"],
        ["019a4f30-7c1b-7000-8000-000000000203", "203.0.113.45"],
        ["019a4f30-7c1b-7000-8000-000000000204", "203.0.113.45"],
        ["019a4f30-7c1b-7000-8000-000000000205", "198.51.100.22"],
      ],
      incidentRiskScore: 92,
    });

    const jobData: IngestBatchJobData = {
      organizationId: ORG_ID,
      apiKeyId: "11111111-1111-4111-8111-111111111111",
      receivedAt: "2026-12-03T18:10:00.000Z",
      hostKey: "Prod-Edge-01",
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
        // Multi-layer attack from 203.0.113.45 -> incident created + auto-SOAR triggered
        {
          sourceLayer: "firewall",
          serviceName: "ufw",
          timestamp: "2026-12-03T18:10:02.000Z",
          message:
            "Dec  3 18:10:02 prod-edge-01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=10.0.1.12 PROTO=TCP SPT=51422 DPT=22",
          rawData: null,
        },
        {
          sourceLayer: "nginx",
          serviceName: "nginx",
          timestamp: "2026-12-03T18:10:03.000Z",
          message:
            '203.0.113.45 - - [03/Dec/2026:18:10:03 +0000] "GET /.env HTTP/1.1" 404 128 "-" "curl/8.5"',
          rawData: null,
        },
        {
          sourceLayer: "linux_auth",
          serviceName: "sshd",
          timestamp: "2026-12-03T18:10:04.000Z",
          message:
            "Dec  3 18:10:04 prod-edge-01 sshd[2001]: Failed password for invalid user root from 203.0.113.45 port 51422 ssh2",
          rawData: null,
        },
        {
          sourceLayer: "linux_auth",
          serviceName: "sshd",
          timestamp: "2026-12-03T18:10:05.000Z",
          message:
            "Dec  3 18:10:05 prod-edge-01 sshd[2002]: Failed password for invalid user admin from 203.0.113.45 port 51423 ssh2",
          rawData: null,
        },
        // Single custom app warning from 198.51.100.22 -> stored, low risk, no incident
        {
          sourceLayer: "custom_app",
          serviceName: "billing-api",
          timestamp: "2026-12-03T18:10:05.000Z",
          message: "Card verification retry",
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
      receivedCount: 6,
      droppedCount: 1,
      insertedCount: 5,
      correlatedIps: 2,
      incidentsTouched: [INCIDENT_ID],
      autoBlockedIps: ["203.0.113.45"],
    });

    expect(queries[0]?.text).toContain('from "organization_settings"');
    expect(queries[1]?.text).toContain('insert into "hosts"');
    expect(queries[1]?.values[1]).toBe("prod-edge-01");
    expect(queries[2]?.text).toContain('insert into "normalized_logs"');
    expect(queries[4]?.text).toContain('insert into "incidents"');
    expect(queries[5]?.text).toContain('update "normalized_logs" set "incident_id"');

    expect(publishedEvents).toHaveLength(2);
    expect(publishedEvents[0]?.type).toBe("logs:ingested");
    expect(publishedEvents[1]?.type).toBe("incident:upserted");
    expect(autoBlocks).toEqual([
      {
        organizationId: ORG_ID,
        incidentId: INCIDENT_ID,
        targetIp: "203.0.113.45",
        durationMinutes: 60,
      },
    ]);
  });

  it("auto-blocks a returning attacker again when their incident is already mitigated", async () => {
    // The first auto-block marked the incident mitigated; that block has since expired.
    const { processor, autoBlocks } = createProcessorHarness({
      settingsRow: {
        customFieldMappings: {},
        noiseFilterEnabled: false,
        noiseFilterRules: {},
        autoBlockEnabled: true,
        autoBlockThreshold: 90,
        defaultBlockDurationMin: 60,
      },
      insertedLogRows: [
        ["019a4f30-7c1b-7000-8000-000000000301", "203.0.113.45"],
        ["019a4f30-7c1b-7000-8000-000000000302", "203.0.113.45"],
        ["019a4f30-7c1b-7000-8000-000000000303", "203.0.113.45"],
      ],
      incidentRiskScore: 92,
      existingIncidentStatus: "mitigated",
    });

    const result = await processor.processBatch({
      organizationId: ORG_ID,
      apiKeyId: "11111111-1111-4111-8111-111111111111",
      receivedAt: "2026-12-03T19:30:00.000Z",
      hostKey: "prod-edge-01",
      hostname: "prod-edge-01",
      hostIp: null,
      osInfo: null,
      agentVersion: null,
      events: [
        {
          sourceLayer: "firewall",
          serviceName: "ufw",
          timestamp: "2026-12-03T19:30:01.000Z",
          message:
            "Dec  3 19:30:01 prod-edge-01 kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.45 DST=10.0.1.12 PROTO=TCP SPT=51422 DPT=22",
          rawData: null,
        },
        {
          sourceLayer: "nginx",
          serviceName: "nginx",
          timestamp: "2026-12-03T19:30:02.000Z",
          message:
            '203.0.113.45 - - [03/Dec/2026:19:30:02 +0000] "GET /.env HTTP/1.1" 404 128 "-" "curl/8.5"',
          rawData: null,
        },
        {
          sourceLayer: "linux_auth",
          serviceName: "sshd",
          timestamp: "2026-12-03T19:30:03.000Z",
          message:
            "Dec  3 19:30:03 prod-edge-01 sshd[2001]: Failed password for invalid user root from 203.0.113.45 port 51422 ssh2",
          rawData: null,
        },
      ],
    });

    expect(result.incidentsTouched).toEqual([INCIDENT_ID]);
    expect(result.autoBlockedIps).toEqual(["203.0.113.45"]);
    expect(autoBlocks).toEqual([
      {
        organizationId: ORG_ID,
        incidentId: INCIDENT_ID,
        targetIp: "203.0.113.45",
        durationMinutes: 60,
      },
    ]);
  });

  it("still upserts host and skips normalized_logs insert and correlation when all events are filtered as noise", async () => {
    const { processor, queries, autoBlocks, publishedEvents } = createProcessorHarness();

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
      correlatedIps: 0,
      incidentsTouched: [],
      autoBlockedIps: [],
    });
    expect(queries).toHaveLength(2);
    expect(autoBlocks).toHaveLength(0);
    expect(publishedEvents).toHaveLength(0);
  });
});
