import { describe, expect, it } from "bun:test";

import { BadRequestException, ForbiddenException, NotFoundException } from "@nestjs/common";
import { getTableColumns } from "drizzle-orm";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { EMPTY_BEHAVIOR } from "../correlation/ip-profile-window.js";
import type { IpProfileService } from "../correlation/ip-profile.service.js";
import type { IpProfile } from "../correlation/ip-profile.types.js";
import * as schema from "../database/schema.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { LogsService } from "../logs/logs.service.js";
import type { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import type { RealtimeEvent } from "../realtime/realtime.events.js";
import { IncidentsController } from "./incidents.controller.js";
import {
  type CorrelateIncidentInput,
  IncidentsService,
  needsLlmNarrative,
  shouldReplaceIncidentNarrative,
} from "./incidents.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "33333333-3333-4333-8333-333333333333";
const INCIDENT_ID = "019a4f30-7c1b-7000-8000-000000000010";
const LOG_ID_1 = "019a4f30-7c1b-7000-8000-000000000101";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function makeIncidentTuple(overrides: Partial<schema.IncidentRow> = {}): unknown[] {
  const row: schema.IncidentRow = {
    id: INCIDENT_ID,
    organizationId: ORG_ID,
    attackerIp: "203.0.113.45",
    status: "open",
    riskScore: 75,
    severity: "high",
    layersTouched: ["linux_auth"],
    mitreTactics: ["TA0006"],
    mitreTechniques: ["T1110"],
    title: "Credential brute-force attempts from 203.0.113.45",
    aiStoryline: "Observed 6 SSH auth failures.",
    remediationSteps: ["Block 203.0.113.45"],
    analysisSource: "heuristic_fallback",
    ruleScore: 75,
    modelScore: null,
    flaggedBy: "rules",
    timelineDigest: [],
    eventCount: 6,
    firstSeenAt: new Date("2026-12-03T18:08:00.000Z"),
    lastSeenAt: new Date("2026-12-03T18:09:00.000Z"),
    resolvedAt: null,
    resolvedBy: null,
    createdAt: new Date("2026-12-03T18:09:00.000Z"),
    updatedAt: new Date("2026-12-03T18:09:00.000Z"),
    ...overrides,
  };

  return [
    row.id,
    row.organizationId,
    row.attackerIp,
    row.status,
    row.riskScore,
    row.severity,
    row.layersTouched,
    row.mitreTactics,
    row.mitreTechniques,
    row.title,
    row.aiStoryline,
    row.remediationSteps,
    row.analysisSource,
    row.ruleScore,
    row.modelScore,
    row.flaggedBy,
    row.timelineDigest,
    row.eventCount,
    row.firstSeenAt,
    row.lastSeenAt,
    row.resolvedAt,
    row.resolvedBy,
    row.createdAt,
    row.updatedAt,
  ];
}

function makeProfile(): IpProfile {
  return {
    organizationId: ORG_ID,
    ip: "203.0.113.45",
    firstSeenAt: "2026-12-03T18:08:00.000Z",
    lastSeenAt: "2026-12-03T18:10:00.000Z",
    totalEvents: 10,
    counters: {
      firewallBlocks: 4,
      httpResponses: 0,
      http4xx: 0,
      http5xx: 0,
      authFailures: 6,
      authSuccesses: 0,
      appErrors: 0,
      sensitiveProbes: 0,
    },
    behavior: EMPTY_BEHAVIOR,
    layersTouched: ["firewall", "linux_auth"],
    targetedPorts: [22, 80, 443],
    targetedPaths: [],
    targetedUsernames: ["root", "admin"],
    targetedHosts: ["host-1"],
    timeline: [],
  };
}

function makeAssessment(
  overrides: Partial<CorrelateIncidentInput["assessment"]> = {},
): CorrelateIncidentInput["assessment"] {
  return {
    riskScore: 88,
    severity: "critical",
    title: "Multi-layer attack activity from 203.0.113.45",
    mitreTactics: ["TA0043", "TA0006"],
    mitreTechniques: ["T1595", "T1110"],
    aiStoryline: "Escalated across firewall and SSH.",
    remediationSteps: ["Block 203.0.113.45"],
    analysisSource: "heuristic_fallback",
    ruleScore: 88,
    modelScore: null,
    modelFlagged: false,
    narrativeRequested: true,
    ...overrides,
  };
}

function createIncidentsHarness(
  options: {
    existingIncident?: unknown[] | null;
    listRows?: unknown[][];
    updatedRow?: unknown[] | null;
    ipProfile?: IpProfile | null;
  } = {},
) {
  // Every statement in order (transaction control, the advisory lock, publishes) ...
  const statements: RecordedQuery[] = [];
  // ... and only the data queries, which most tests index into.
  const queries: RecordedQuery[] = [];

  const database = createTestDatabaseService(
    (text, values) => {
      statements.push({ text, values });
      if (
        ["begin", "commit", "rollback"].includes(text) ||
        text.includes("pg_advisory_xact_lock")
      ) {
        return [];
      }
      queries.push({ text, values });

      if (text.includes('from "incidents"')) {
        if (options.listRows !== undefined) {
          return options.listRows;
        }
        return options.existingIncident ? [options.existingIncident] : [];
      }

      if (text.startsWith('insert into "incidents"')) {
        return [makeIncidentTuple({ riskScore: 88, severity: "critical" })];
      }

      if (text.startsWith('update "incidents"')) {
        return options.updatedRow === null
          ? []
          : [options.updatedRow ?? makeIncidentTuple({ riskScore: 88, severity: "critical" })];
      }

      return [];
    },
    { recordTransactions: true },
  );
  const logs = new LogsService(database);
  const ipProfiles = {
    getProfile: () => Promise.resolve(options.ipProfile ?? null),
  } as unknown as IpProfileService;

  const publishedEvents: RealtimeEvent[] = [];
  const realtimeBus = {
    publish: (event: RealtimeEvent) => {
      publishedEvents.push(event);
      statements.push({ text: `publish ${event.type}`, values: [] });
      return Promise.resolve();
    },
  } as unknown as RealtimeBusService;

  const service = new IncidentsService(database, logs, ipProfiles, realtimeBus);
  const controller = new IncidentsController(service);

  return { service, controller, queries, statements, publishedEvents };
}

describe("IncidentsService & IncidentsController", () => {
  it("inserts a new open incident when none is active, links normalized_logs, and publishes incident:upserted", async () => {
    const { service, queries, publishedEvents } = createIncidentsHarness({
      existingIncident: null,
    });

    const result = await service.correlateAndUpsertIncident({
      organizationId: ORG_ID,
      attackerIp: "203.0.113.45",
      profile: makeProfile(),
      assessment: makeAssessment(),
      logIds: [LOG_ID_1],
      batchEventCount: 1,
    });

    expect(result.created).toBe(true);
    expect(result.incident.id).toBe(INCIDENT_ID);
    expect(queries).toHaveLength(3);
    expect(queries[0]?.text).toContain('from "incidents"');
    expect(queries[1]?.text).toContain('insert into "incidents"');
    expect(queries[2]?.text).toContain('update "normalized_logs" set "incident_id"');
    expect(queries[2]?.values).toEqual([INCIDENT_ID, ORG_ID, LOG_ID_1]);
    expect(publishedEvents).toHaveLength(1);
    expect(publishedEvents[0]).toMatchObject({
      type: "incident:upserted",
      organizationId: ORG_ID,
      created: true,
    });
  });

  it("updates an existing active incident by merging layers, MITRE arrays, and event_count atomically", async () => {
    const { service, queries } = createIncidentsHarness({
      existingIncident: makeIncidentTuple(),
    });

    const result = await service.correlateAndUpsertIncident({
      organizationId: ORG_ID,
      attackerIp: "203.0.113.45",
      profile: makeProfile(),
      assessment: makeAssessment(),
      logIds: [LOG_ID_1],
      batchEventCount: 4,
    });

    expect(result.created).toBe(false);
    expect(queries[1]?.text).toContain('update "incidents" set');
    expect(queries[1]?.text).toContain('"event_count" = "incidents"."event_count" +');
    expect(queries[1]?.text).toContain('LEAST("incidents"."first_seen_at"');
    expect(queries[1]?.text).toContain('GREATEST("incidents"."last_seen_at"');
    expect(queries[1]?.values).toContain('{"linux_auth","firewall"}');
    expect(queries[1]?.values).toContain('{"TA0006","TA0043"}');
  });

  it("serializes upserts per attacker IP: lock, select and write commit together, then link and publish", async () => {
    const { service, statements } = createIncidentsHarness({ existingIncident: null });

    await service.correlateAndUpsertIncident({
      organizationId: ORG_ID,
      attackerIp: "203.0.113.45",
      profile: makeProfile(),
      assessment: makeAssessment(),
      logIds: [LOG_ID_1],
      batchEventCount: 1,
    });

    expect(statements.map((statement) => statement.text.split(" from ")[0])).toEqual([
      "begin",
      "SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))",
      expect.stringMatching(/^select /),
      expect.stringMatching(/^insert into "incidents"/),
      "commit",
      expect.stringMatching(/^update "normalized_logs"/),
      "publish incident:upserted",
    ]);
    expect(statements[1]?.values).toEqual([ORG_ID, "203.0.113.45"]);
  });

  it("opens a new incident when the active one was resolved between the select and the update", async () => {
    const { service, queries } = createIncidentsHarness({
      existingIncident: makeIncidentTuple(),
      updatedRow: null,
    });

    const result = await service.correlateAndUpsertIncident({
      organizationId: ORG_ID,
      attackerIp: "203.0.113.45",
      profile: makeProfile(),
      assessment: makeAssessment(),
      logIds: [],
      batchEventCount: 1,
    });

    const update = queries.find((q) => q.text.startsWith('update "incidents"'));
    expect(update?.text).toContain('"incidents"."status" in ($');
    expect(update?.values).toEqual(expect.arrayContaining(["open", "mitigated"]));
    expect(result.created).toBe(true);
    expect(queries.some((q) => q.text.startsWith('insert into "incidents"'))).toBe(true);
  });

  it("persists analysis_source on insert", async () => {
    const { service, queries } = createIncidentsHarness({ existingIncident: null });

    await service.correlateAndUpsertIncident({
      organizationId: ORG_ID,
      attackerIp: "203.0.113.45",
      profile: makeProfile(),
      assessment: makeAssessment({ analysisSource: "ai_stage2_rag" }),
      logIds: [],
      batchEventCount: 1,
    });

    expect(queries[1]?.text).toContain('"analysis_source"');
    expect(queries[1]?.values).toContain("ai_stage2_rag");
  });

  it("keeps an LLM-written narrative and its analysis_source when no new one was requested, even at a higher score", async () => {
    const { service, queries } = createIncidentsHarness({
      existingIncident: makeIncidentTuple({
        riskScore: 90,
        title: "LLM title",
        aiStoryline: "LLM storyline",
        analysisSource: "ai_stage2",
      }),
    });

    await service.correlateAndUpsertIncident({
      organizationId: ORG_ID,
      attackerIp: "203.0.113.45",
      profile: makeProfile(),
      assessment: makeAssessment({
        riskScore: 95,
        narrativeRequested: false,
        title: "RAG title",
        aiStoryline: "RAG storyline",
        analysisSource: "ai_stage2_rag",
      }),
      logIds: [],
      batchEventCount: 1,
    });

    expect(queries[1]?.text).toContain('"analysis_source" = $');
    expect(queries[1]?.values).toContain("LLM title");
    expect(queries[1]?.values).toContain("LLM storyline");
    expect(queries[1]?.values).toContain("ai_stage2");
    expect(queries[1]?.values).not.toContain("RAG storyline");
    expect(queries[1]?.values).not.toContain("ai_stage2_rag");
  });

  it.each([
    // [existing incident, new assessment, stored rule score, model score, flagged by]
    [
      "a model match on a rules incident",
      {},
      { modelScore: 0.97, modelFlagged: true },
      88,
      0.97,
      "both",
    ],
    [
      "a later batch the model finds normal",
      { ruleScore: 90, modelScore: 0.99, flaggedBy: "both" },
      { modelScore: 0.2 },
      90,
      0.99,
      "both",
    ],
    [
      "rules catching up with a model-only incident",
      { ruleScore: 10, riskScore: 40, modelScore: 1, flaggedBy: "model" },
      {},
      88,
      1,
      "both",
    ],
    [
      "an incident from before the model, whose rule score was its risk score",
      { ruleScore: null, riskScore: 95, flaggedBy: null },
      {},
      95,
      null,
      "rules",
    ],
  ] as const)(
    "merges the scores of %s",
    async (_name, existing, incoming, rule, model, flaggedBy) => {
      const { service, queries } = createIncidentsHarness({
        existingIncident: makeIncidentTuple(existing),
      });

      await service.correlateAndUpsertIncident({
        organizationId: ORG_ID,
        attackerIp: "203.0.113.45",
        profile: makeProfile(),
        assessment: makeAssessment(incoming),
        logIds: [],
        batchEventCount: 1,
      });

      const update = queries[1];
      const written = (column: string): unknown => {
        const position = new RegExp(`"${column}" = \\$(\\d+)`).exec(update?.text ?? "")?.[1];
        return update?.values[Number(position) - 1];
      };
      expect(written("rule_score")).toBe(rule);
      expect(written("model_score")).toBe(model);
      expect(written("flagged_by")).toBe(flaggedBy);
    },
  );

  it("decides narrative replacement by analysis source, request and risk score", () => {
    const llm = { aiStoryline: "x", analysisSource: "ai_stage2", riskScore: 70 } as const;
    const rag = { aiStoryline: "x", analysisSource: "ai_stage2_rag", riskScore: 70 } as const;
    const legacy = { aiStoryline: "x", analysisSource: null, riskScore: 70 } as const;

    expect(
      shouldReplaceIncidentNarrative(
        { ...llm, aiStoryline: null },
        {
          analysisSource: "heuristic_fallback",
          riskScore: 10,
          narrativeRequested: false,
        },
      ),
    ).toBe(true);
    expect(
      shouldReplaceIncidentNarrative(rag, {
        analysisSource: "ai_stage2",
        riskScore: 10,
        narrativeRequested: true,
      }),
    ).toBe(true);
    expect(
      shouldReplaceIncidentNarrative(llm, {
        analysisSource: "ai_stage2_rag",
        riskScore: 100,
        narrativeRequested: false,
      }),
    ).toBe(false);
    expect(
      shouldReplaceIncidentNarrative(llm, {
        analysisSource: "heuristic_fallback",
        riskScore: 70,
        narrativeRequested: true,
      }),
    ).toBe(true);
    expect(
      shouldReplaceIncidentNarrative(rag, {
        analysisSource: "ai_stage1",
        riskScore: 10,
        narrativeRequested: true,
      }),
    ).toBe(true);
    expect(
      shouldReplaceIncidentNarrative(legacy, {
        analysisSource: "heuristic_fallback",
        riskScore: 69,
        narrativeRequested: true,
      }),
    ).toBe(false);
    expect(
      shouldReplaceIncidentNarrative(legacy, {
        analysisSource: "heuristic_fallback",
        riskScore: 70,
        narrativeRequested: true,
      }),
    ).toBe(true);
  });

  it("asks for an LLM narrative only when the incident has none or it is out of date", () => {
    const row = (overrides: Partial<schema.IncidentRow>): schema.IncidentRow => {
      const values = makeIncidentTuple(overrides);
      const columns = Object.keys(getTableColumns(schema.incidents));
      return Object.fromEntries(columns.map((key, index) => [key, values[index]])) as never;
    };
    const written = row({ analysisSource: "ai_stage2", ruleScore: 78, riskScore: 93 });
    const rules = { severity: "high", mitreTechniques: ["T1110"] } as const;
    const ask = (
      existing: schema.IncidentRow | undefined,
      now: { severity: schema.IncidentSeverity; mitreTechniques: readonly string[] } = rules,
    ) => needsLlmNarrative(existing, { ...now, mitreTechniques: [...now.mitreTechniques] });

    expect(ask(undefined)).toBe(true);
    expect(ask(row({ analysisSource: "ai_stage2_rag" }))).toBe(true);
    expect(ask(written)).toBe(false);
    // The model's points had already made the incident critical. The rules had not.
    expect(ask(written, { ...rules, severity: "critical" })).toBe(true);
    // The attacker got in.
    expect(ask(written, { ...rules, mitreTechniques: ["T1110", "T1078"] })).toBe(true);
    // Later, quieter traffic from the same address.
    expect(ask(written, { severity: "medium", mitreTechniques: ["T1595"] })).toBe(false);
  });

  it("lists incidents filtered by org, status, severity, and attacker_ip ordered by risk_score DESC", async () => {
    const { controller, queries } = createIncidentsHarness({
      listRows: [makeIncidentTuple()],
    });
    const auth: VerifiedUserAuth = {
      userId: USER_ID,
      email: "analyst@cyberledger.dev",
      organizationId: ORG_ID,
      role: "analyst",
    };

    const response = await controller.list(auth, {
      status: "open",
      severity: "high",
      attacker_ip: "203.0.113.45",
      limit: "20",
      offset: "10",
    });

    expect(response.incidents).toHaveLength(1);
    expect(queries[0]?.text).toContain(
      'order by "incidents"."risk_score" desc, "incidents"."last_seen_at" desc',
    );
    expect(queries[0]?.values).toEqual([ORG_ID, "open", "high", "203.0.113.45", 20, 10]);
  });

  it("returns incident detail with linked logs and live Redis IP profile, and 404 when missing", async () => {
    const profile = makeProfile();
    const { service, queries } = createIncidentsHarness({
      existingIncident: makeIncidentTuple(),
      ipProfile: profile,
    });

    const detail = await service.getById(ORG_ID, INCIDENT_ID);
    expect(detail.incident.id).toBe(INCIDENT_ID);
    expect(detail.ipProfile).toEqual(profile);
    expect(queries[1]?.text).toContain('from "normalized_logs"');

    const missing = createIncidentsHarness({ existingIncident: null });
    await expect(missing.service.getById(ORG_ID, INCIDENT_ID)).rejects.toBeInstanceOf(
      NotFoundException,
    );
  });

  it("updates incident status with COALESCE(resolved_at, NOW()), publishes realtime update, blocks viewers, and validates inputs", async () => {
    const { controller, queries, publishedEvents } = createIncidentsHarness({
      updatedRow: makeIncidentTuple({ status: "resolved", resolvedBy: USER_ID }),
    });
    const analyst: VerifiedUserAuth = {
      userId: USER_ID,
      email: "analyst@cyberledger.dev",
      organizationId: ORG_ID,
      role: "analyst",
    };

    const resolved = await controller.updateStatus(analyst, INCIDENT_ID, { status: "resolved" });
    expect(resolved.status).toBe("resolved");
    expect(queries[0]?.text).toContain('COALESCE("incidents"."resolved_at", NOW())');
    expect(publishedEvents).toHaveLength(1);
    expect(publishedEvents[0]).toMatchObject({
      type: "incident:upserted",
      organizationId: ORG_ID,
      created: false,
    });

    const viewer: VerifiedUserAuth = { ...analyst, role: "viewer" };
    await expect(
      controller.updateStatus(viewer, INCIDENT_ID, { status: "resolved" }),
    ).rejects.toBeInstanceOf(ForbiddenException);

    await expect(controller.list(analyst, { attacker_ip: "not-an-ip" })).rejects.toBeInstanceOf(
      BadRequestException,
    );

    await expect(
      controller.updateStatus(analyst, "not-a-uuid", { status: "resolved" }),
    ).rejects.toBeInstanceOf(BadRequestException);

    const crossOrg = createIncidentsHarness({ updatedRow: null });
    await expect(
      crossOrg.service.updateStatus(analyst, INCIDENT_ID, "resolved"),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it("marks open incidents as mitigated and emits incident:upserted, and no-ops without publishing when non-open", async () => {
    const openHarness = createIncidentsHarness({
      updatedRow: makeIncidentTuple({ status: "mitigated" }),
    });
    const mitigated = await openHarness.service.markMitigatedIfOpen(ORG_ID, INCIDENT_ID);
    expect(mitigated?.status).toBe("mitigated");
    expect(openHarness.queries[0]?.text).toContain('update "incidents" set "status" = $1');
    expect(openHarness.queries[0]?.values).toEqual(["mitigated", INCIDENT_ID, ORG_ID, "open"]);
    expect(openHarness.publishedEvents).toHaveLength(1);
    expect(openHarness.publishedEvents[0]).toMatchObject({
      type: "incident:upserted",
      organizationId: ORG_ID,
      created: false,
      incident: { id: INCIDENT_ID, status: "mitigated" },
    });

    const nonOpenHarness = createIncidentsHarness({ updatedRow: null });
    const skipped = await nonOpenHarness.service.markMitigatedIfOpen(ORG_ID, INCIDENT_ID);
    expect(skipped).toBeNull();
    expect(nonOpenHarness.publishedEvents).toHaveLength(0);
  });
});
