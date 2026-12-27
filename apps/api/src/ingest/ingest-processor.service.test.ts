import { describe, expect, it } from "bun:test";

import { getTableColumns } from "drizzle-orm";

import { AiTriageService } from "../correlation/ai-triage.service.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import * as schema from "../database/schema.js";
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
  riskScore: number,
  ruleScore: number,
  overrides: Partial<schema.IncidentRow> = {},
): unknown[] {
  const now = new Date("2026-12-03T18:10:05.000Z");
  const row: schema.IncidentRow = {
    id: INCIDENT_ID,
    organizationId: ORG_ID,
    attackerIp,
    status: "open",
    riskScore,
    severity: "critical",
    layersTouched: ["firewall", "nginx", "linux_auth"],
    mitreTactics: ["TA0043", "TA0006", "TA0001"],
    mitreTechniques: ["T1595", "T1110", "T1190"],
    title: `Multi-layer attack activity from ${attackerIp}`,
    aiStoryline: "Storyline",
    remediationSteps: ["Block IP"],
    analysisSource: "heuristic_fallback",
    ruleScore,
    modelScore: null,
    flaggedBy: "rules",
    timelineDigest: [],
    eventCount: 4,
    firstSeenAt: now,
    lastSeenAt: now,
    resolvedAt: null,
    resolvedBy: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
  return Object.keys(getTableColumns(schema.incidents)).map(
    (key) => row[key as keyof schema.IncidentRow],
  );
}

function makeStoredLog(id: string, srcIp: string | null): schema.NormalizedLogRow {
  return {
    id,
    organizationId: ORG_ID,
    hostId: HOST_ID,
    incidentId: null,
    timestamp: new Date("2026-12-03T18:10:02.000Z"),
    ingestedAt: new Date("2026-12-03T18:10:06.123Z"),
    sourceLayer: "firewall",
    serviceName: "ufw",
    srcIp,
    srcPort: 51422,
    dstIp: "10.0.1.12",
    dstPort: 22,
    username: null,
    httpMethod: null,
    endpoint: null,
    statusCode: null,
    action: "block",
    outcome: "blocked",
    severityInitial: "medium",
    rawMessage: "[UFW BLOCK] IN=eth0",
    rawData: { kernel: true },
  };
}

/** `insert … returning` row as the bun-sql driver hands it to Drizzle: values in column order. */
function toNormalizedLogTuple(row: schema.NormalizedLogRow): unknown[] {
  return Object.keys(getTableColumns(schema.normalizedLogs)).map(
    (key) => row[key as keyof schema.NormalizedLogRow],
  );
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
    insertedLogs?: schema.NormalizedLogRow[];
    incidentRiskScore?: number;
    incidentRuleScore?: number;
    activeIncident?: Partial<schema.IncidentRow>;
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
      return (options.insertedLogs ?? []).map(toNormalizedLogTuple);
    }

    if (text.startsWith('insert into "incidents"')) {
      const riskScore = options.incidentRiskScore ?? 92;
      return [makeIncidentTuple("203.0.113.45", riskScore, options.incidentRuleScore ?? riskScore)];
    }

    if (options.activeIncident && /(from|^update) "incidents"/.test(text)) {
      return [makeIncidentTuple("203.0.113.45", 80, 80, options.activeIncident)];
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

describe.serial("IngestProcessorService", () => {
  it("loads org settings, filters noise, upserts host, correlates incidents, publishes realtime update, and triggers auto-SOAR at threshold", async () => {
    const insertedLogs = [
      makeStoredLog("019a4f30-7c1b-7000-8000-000000000201", "203.0.113.45"),
      makeStoredLog("019a4f30-7c1b-7000-8000-000000000202", "203.0.113.45"),
      makeStoredLog("019a4f30-7c1b-7000-8000-000000000203", "203.0.113.45"),
      makeStoredLog("019a4f30-7c1b-7000-8000-000000000204", "203.0.113.45"),
      makeStoredLog("019a4f30-7c1b-7000-8000-000000000205", "198.51.100.22"),
    ];
    const { processor, queries, autoBlocks, publishedEvents } = createProcessorHarness({
      settingsRow: {
        customFieldMappings: { src_ip: ["meta.edgeIp"] },
        noiseFilterEnabled: true,
        noiseFilterRules: {},
        autoBlockEnabled: true,
        autoBlockThreshold: 90,
        defaultBlockDurationMin: 60,
      },
      insertedLogs,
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
    expect(queries[3]?.text).toContain('from "incidents"');
    expect(queries[4]?.text).toContain("pg_advisory_xact_lock");
    expect(queries[6]?.text).toContain('insert into "incidents"');
    expect(queries[7]?.text).toContain('update "normalized_logs" set "incident_id"');
    expect(queries[7]?.values).toContain("019a4f30-7c1b-7000-8000-000000000204");
    expect(queries[7]?.values).not.toContain("019a4f30-7c1b-7000-8000-000000000205");

    expect(publishedEvents).toHaveLength(2);
    expect(publishedEvents[0]).toEqual({
      type: "logs:ingested",
      organizationId: ORG_ID,
      logs: insertedLogs,
    });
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

  it.each([
    [89, []],
    [90, ["203.0.113.45"]],
  ])(
    "auto-blocks on the rule score, not on model points: risk 100, rules %p",
    async (incidentRuleScore, blocked) => {
      const { processor, autoBlocks } = createProcessorHarness({
        settingsRow: {
          customFieldMappings: {},
          noiseFilterEnabled: true,
          noiseFilterRules: {},
          autoBlockEnabled: true,
          autoBlockThreshold: 90,
          defaultBlockDurationMin: 60,
        },
        incidentRiskScore: 100,
        incidentRuleScore,
      });

      const result = await processor.processBatch({
        organizationId: ORG_ID,
        apiKeyId: "11111111-1111-4111-8111-111111111111",
        receivedAt: "2026-12-03T18:10:00.000Z",
        hostKey: "prod-edge-01",
        hostname: "prod-edge-01",
        hostIp: null,
        osInfo: null,
        agentVersion: null,
        events: Array.from({ length: 20 }, () => ({
          sourceLayer: "linux_auth" as const,
          serviceName: "sshd",
          timestamp: "2026-12-03T18:10:04.000Z",
          message:
            "Dec  3 18:10:04 prod-edge-01 sshd[2001]: Failed password for root from 203.0.113.45 port 51422 ssh2",
          rawData: null,
        })),
      });

      expect(result.incidentsTouched).toEqual([INCIDENT_ID]);
      expect(result.autoBlockedIps).toEqual(blocked);
      expect(autoBlocks).toHaveLength(blocked.length);
    },
  );

  it.each([
    ["no incident yet", undefined, true],
    ["a template story", { analysisSource: "ai_stage2_rag", mitreTechniques: ["T1110"] }, true],
    ["an up-to-date LLM story", { analysisSource: "ai_stage2", mitreTechniques: ["T1110"] }, false],
    [
      "an LLM story from before the brute force",
      { analysisSource: "ai_stage2", mitreTechniques: ["T1595"] },
      true,
    ],
  ] as const)(
    "with %s, decides whether the LLM writes one",
    async (_name, activeIncident, asks) => {
      const prevUrl = process.env.AI_SERVICE_URL;
      const prevFetch = globalThis.fetch;
      process.env.AI_SERVICE_URL = "http://ai.internal:8000";
      const asked: unknown[] = [];
      globalThis.fetch = ((_input: unknown, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { write_narrative: unknown };
        asked.push(body.write_narrative);
        return Promise.resolve(Response.json({ title: "Brute force" }));
      }) as unknown as typeof fetch;

      try {
        const { processor } = createProcessorHarness({
          activeIncident: activeIncident && {
            ...activeIncident,
            mitreTechniques: [...activeIncident.mitreTechniques],
          },
        });
        await processor.processBatch({
          organizationId: ORG_ID,
          apiKeyId: "11111111-1111-4111-8111-111111111111",
          receivedAt: "2026-12-03T18:10:00.000Z",
          hostKey: "prod-edge-01",
          hostname: "prod-edge-01",
          hostIp: null,
          osInfo: null,
          agentVersion: null,
          events: Array.from({ length: 20 }, (_, index) => ({
            sourceLayer: "linux_auth" as const,
            serviceName: "sshd",
            timestamp: "2026-12-03T18:10:04.000Z",
            message: `Dec  3 18:10:04 prod-edge-01 sshd[2001]: Failed password for ${index % 2 ? "root" : "admin"} from 203.0.113.45 port 51422 ssh2`,
            rawData: null,
          })),
        });
        expect(asked).toEqual([asks]);
      } finally {
        globalThis.fetch = prevFetch;
        if (prevUrl === undefined) {
          delete process.env.AI_SERVICE_URL;
        } else {
          process.env.AI_SERVICE_URL = prevUrl;
        }
      }
    },
  );

  it("streams the first 50 stored rows of a large batch", async () => {
    const insertedLogs = Array.from({ length: 51 }, (_, index) =>
      makeStoredLog(`019a4f30-7c1b-7000-8000-${String(index).padStart(12, "0")}`, null),
    );
    const { processor, publishedEvents } = createProcessorHarness({ insertedLogs });

    await processor.processBatch({
      organizationId: ORG_ID,
      apiKeyId: "11111111-1111-4111-8111-111111111111",
      receivedAt: "2026-12-03T18:10:00.000Z",
      hostKey: "prod-edge-03",
      hostname: "prod-edge-03",
      hostIp: null,
      osInfo: null,
      agentVersion: null,
      events: Array.from({ length: 51 }, () => ({
        sourceLayer: "custom_app" as const,
        serviceName: "billing-api",
        timestamp: "2026-12-03T18:10:01.000Z",
        message: "Card verification retry",
        rawData: null,
      })),
    });

    expect(publishedEvents).toEqual([
      { type: "logs:ingested", organizationId: ORG_ID, logs: insertedLogs.slice(0, 50) },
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
