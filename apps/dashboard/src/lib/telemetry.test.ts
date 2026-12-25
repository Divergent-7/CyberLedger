import { describe, expect, it } from "bun:test";

import {
  analysisSourceBadge,
  applyDeliveryUpdate,
  buildAttackVectors,
  buildTrafficSeries,
  isIpCurrentlyBlocked,
  logToFeedRow,
  markIncidentMitigated,
  mergeIngestedLogs,
  summarizeDeliveries,
  upsertIncidentList,
} from "./telemetry";
import type {
  ApiHost,
  ApiIncident,
  ApiLogsResponse,
  ApiMitigationDelivery,
  ApiMitigationWithDeliveries,
  ApiNormalizedLog,
  LogsQueryFilter,
} from "./types";

function makeIncident(overrides: Partial<ApiIncident> = {}): ApiIncident {
  return {
    id: "inc-1",
    organizationId: "org-1",
    attackerIp: "203.0.113.45",
    status: "open",
    riskScore: 88,
    severity: "high",
    layersTouched: ["linux_auth"],
    mitreTactics: ["TA0006"],
    mitreTechniques: ["T1110"],
    title: "SSH brute force",
    aiStoryline: "Observed 20 failed SSH logins.",
    remediationSteps: ["Block IP"],
    analysisSource: "ai_stage2",
    ruleScore: 88,
    modelScore: null,
    flaggedBy: "rules",
    timelineDigest: [],
    eventCount: 20,
    firstSeenAt: "2026-12-03T18:00:00.000Z",
    lastSeenAt: "2026-12-03T18:10:00.000Z",
    resolvedAt: null,
    resolvedBy: null,
    createdAt: "2026-12-03T18:00:00.000Z",
    updatedAt: "2026-12-03T18:10:00.000Z",
    ...overrides,
  };
}

function makeLog(overrides: Partial<ApiNormalizedLog> = {}): ApiNormalizedLog {
  return {
    id: "log-1",
    organizationId: "org-1",
    hostId: "host-1",
    incidentId: null,
    timestamp: "2026-12-03T18:05:00.000Z",
    ingestedAt: "2026-12-03T18:05:01.000Z",
    sourceLayer: "nginx",
    serviceName: "nginx",
    srcIp: "203.0.113.45",
    srcPort: null,
    dstIp: null,
    dstPort: 443,
    username: null,
    httpMethod: "POST",
    endpoint: "/api/login",
    statusCode: 401,
    action: "http_request",
    outcome: "failure",
    severityInitial: "medium",
    rawMessage: "POST /api/login 401",
    rawData: null,
    ...overrides,
  };
}

describe("dashboard telemetry helpers", () => {
  it("labels each incident analysis source, including legacy null rows", () => {
    expect(analysisSourceBadge("ai_stage2").label).toBe("LLM");
    expect(analysisSourceBadge("ai_stage2_rag").label).toBe("MITRE RAG");
    expect(analysisSourceBadge("ai_stage1").label).toBe("AI stage 1");
    expect(analysisSourceBadge("heuristic_fallback").label).toBe("Rule-based");
    expect(analysisSourceBadge(null).label).toBe("Unknown source");
  });

  it("buckets normalized logs into traffic and threat time series", () => {
    const now = new Date("2026-12-03T19:00:00.000Z");
    const series = buildTrafficSeries(
      [
        makeLog({
          id: "l1",
          timestamp: "2026-12-03T18:55:00.000Z",
          statusCode: 200,
          outcome: "success",
        }),
        makeLog({
          id: "l2",
          timestamp: "2026-12-03T18:56:00.000Z",
          statusCode: 401,
          outcome: "failure",
        }),
        makeLog({ id: "l3", timestamp: "2026-12-03T18:05:00.000Z", outcome: "denied" }),
      ],
      "1h",
      now,
    );

    expect(series).toHaveLength(12);
    const totalEvents = series.reduce((sum, pt) => sum + pt.events, 0);
    const totalThreats = series.reduce((sum, pt) => sum + pt.threats, 0);
    expect(totalEvents).toBe(3);
    expect(totalThreats).toBe(2);
  });

  it("aggregates MITRE attack vectors from live incidents", () => {
    const { vectors, maxCount, totalHits } = buildAttackVectors([
      makeIncident({ id: "1", mitreTechniques: ["T1110", "T1595"], eventCount: 15 }),
      makeIncident({ id: "2", mitreTechniques: ["T1110"], eventCount: 10 }),
    ]);

    expect(vectors[0]).toMatchObject({ mitre: "T1110", name: "Brute Force", count: 25 });
    expect(vectors[1]).toMatchObject({ mitre: "T1595", name: "Active Scanning", count: 15 });
    expect(maxCount).toBe(25);
    expect(totalHits).toBe(40);
  });

  it("upserts incidents sorted by riskScore DESC then lastSeenAt DESC", () => {
    const initial = [
      makeIncident({ id: "a", riskScore: 70, lastSeenAt: "2026-12-03T18:00:00.000Z" }),
      makeIncident({ id: "b", riskScore: 92, lastSeenAt: "2026-12-03T18:05:00.000Z" }),
    ];

    const updated = upsertIncidentList(
      initial,
      makeIncident({ id: "a", riskScore: 95, lastSeenAt: "2026-12-03T18:09:00.000Z" }),
    );
    expect(updated.map((item) => item.id)).toEqual(["a", "b"]);
    expect(updated[0]?.riskScore).toBe(95);
  });

  it("marks only open incidents mitigated after an IP block", () => {
    const list = [
      makeIncident({ id: "open", status: "open" }),
      makeIncident({ id: "resolved", status: "resolved" }),
      makeIncident({ id: "fp", status: "false_positive" }),
    ];

    expect(markIncidentMitigated(list, "open").map((inc) => inc.status)).toEqual([
      "mitigated",
      "resolved",
      "false_positive",
    ]);
    expect(markIncidentMitigated(list, "resolved")[1]?.status).toBe("resolved");
    expect(markIncidentMitigated(list, "fp")[2]?.status).toBe("false_positive");
  });

  describe("mergeIngestedLogs", () => {
    const nowMs = Date.parse("2026-12-03T18:10:00.000Z");
    const allLogs: LogsQueryFilter = { range: "1h", hostId: "all", layerFilter: "all", query: "" };
    const page = (logs: ApiNormalizedLog[]): ApiLogsResponse => ({
      logs,
      total: logs.length,
      limit: 200,
      offset: 0,
      nextCursor: null,
    });
    const merged = (incoming: ApiNormalizedLog[], filter: LogsQueryFilter) =>
      mergeIngestedLogs(page([makeLog({ id: "old" })]), incoming, filter, nowMs);

    it("adds new rows newest-first and counts them when no filter is set", () => {
      const result = merged(
        [
          makeLog({ id: "a", timestamp: "2026-12-03T18:06:00.000Z" }),
          makeLog({ id: "b", timestamp: "2026-12-03T18:08:00.000Z" }),
          makeLog({ id: "old" }),
        ],
        allLogs,
      );
      expect(result.logs.map((row) => row.id)).toEqual(["b", "a", "old"]);
      expect(result.total).toBe(3);
    });

    it("drops rows from other hosts and layers", () => {
      const result = merged(
        [
          makeLog({ id: "other-host", hostId: "host-2" }),
          makeLog({ id: "other-layer", sourceLayer: "linux_auth" }),
          makeLog({ id: "match" }),
        ],
        { ...allLogs, hostId: "host-1", layerFilter: "nginx" },
      );
      expect(result.logs.map((row) => row.id)).toEqual(["match", "old"]);
      expect(result.total).toBe(2);
    });

    it("drops rows older than the selected range", () => {
      const result = merged(
        [makeLog({ id: "stale", timestamp: "2026-12-03T17:00:00.000Z" })],
        allLogs,
      );
      expect(result.logs.map((row) => row.id)).toEqual(["old"]);
      expect(result.total).toBe(1);
    });

    it("matches search case-insensitively on the columns the API searches", () => {
      const result = merged(
        [
          makeLog({ id: "by-user", username: "ROOT", rawMessage: "x", endpoint: null }),
          makeLog({ id: "by-ip-only", srcIp: "10.0.0.9", rawMessage: "x", endpoint: null }),
        ],
        { ...allLogs, query: " root " },
      );
      expect(result.logs.map((row) => row.id)).toEqual(["by-user", "old"]);
    });
  });

  it("tracks active IP blocks and applies live mitigation delivery updates", () => {
    const nowMs = Date.parse("2026-12-03T18:30:00.000Z");
    const delivery: ApiMitigationDelivery = {
      id: "del-1",
      mitigationId: "mit-1",
      hostId: "host-1",
      status: "pending",
      errorMessage: null,
      appliedAt: null,
      updatedAt: "2026-12-03T18:10:00.000Z",
    };

    const mitigations: ApiMitigationWithDeliveries[] = [
      {
        mitigation: {
          id: "mit-1",
          organizationId: "org-1",
          incidentId: "inc-1",
          targetIp: "203.0.113.45",
          action: "block",
          triggerSource: "manual_operator",
          durationMinutes: 60,
          expiresAt: "2026-12-03T19:10:00.000Z",
          triggeredBy: "user-1",
          createdAt: "2026-12-03T18:10:00.000Z",
        },
        deliveries: [delivery],
      },
    ];

    expect(isIpCurrentlyBlocked("203.0.113.45", mitigations, nowMs)).toBe(true);
    expect(
      isIpCurrentlyBlocked("203.0.113.45", mitigations, Date.parse("2026-12-03T19:15:00.000Z")),
    ).toBe(false);

    const updated = applyDeliveryUpdate(mitigations, {
      ...delivery,
      status: "applied",
      appliedAt: "2026-12-03T18:10:02.000Z",
    });

    expect(summarizeDeliveries(updated[0]?.deliveries ?? [])).toEqual({
      applied: 1,
      pending: 0,
      failed: 0,
      total: 1,
    });
  });

  it("formats normalized logs into feed rows with host fallback", () => {
    const hosts = new Map<string, ApiHost>([
      [
        "host-1",
        {
          id: "host-1",
          organizationId: "org-1",
          hostKey: "edge-01",
          hostname: "edge-01.prod",
          ipAddress: "10.0.1.10",
          osInfo: "Ubuntu 24.04",
          agentVersion: "0.1.0",
          status: "online",
          lastLogAt: null,
          lastSeenAt: null,
          createdAt: "2026-12-03T18:00:00.000Z",
        },
      ],
    ]);

    const row = logToFeedRow(makeLog(), hosts, true);
    expect(row.cls).toBe("warn");
    expect(row.ip).toBe("203.0.113.45");
    expect(row.msg).toBe("POST /api/login 401");
    expect(row.tag).toBe("nginx:failure");
    expect(row.hostName).toBe("edge-01.prod");
    expect(row.isNew).toBe(true);
  });
});
