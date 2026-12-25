import { describe, expect, it } from "bun:test";

import { BadRequestException, ConflictException, ForbiddenException } from "@nestjs/common";

import type { AllowlistsService } from "../allowlists/allowlists.service.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { IpProfileService } from "../correlation/ip-profile.service.js";
import type * as schema from "../database/schema.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { HostsService } from "../hosts/hosts.service.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { LogsService } from "../logs/logs.service.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import type { RealtimeEvent } from "../realtime/realtime.events.js";
import type { RedisService } from "../redis/redis.service.js";
import { SettingsService } from "../settings/settings.service.js";
import { MitigationsController } from "./mitigations.controller.js";
import { MitigationsService } from "./mitigations.service.js";
import type { AutoUnblockJobData, SoarQueueService } from "./soar.queue.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "33333333-3333-4333-8333-333333333333";
const INCIDENT_ID = "019a4f30-7c1b-7000-8000-000000000010";
const MITIGATION_ID = "019a4f30-7c1b-7000-8000-000000000501";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";
const DELIVERY_ID = "019a4f30-7c1b-7000-8000-000000000601";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function makeMitigationTuple(overrides: Partial<schema.MitigationRow> = {}): unknown[] {
  const row: schema.MitigationRow = {
    id: MITIGATION_ID,
    organizationId: ORG_ID,
    incidentId: INCIDENT_ID,
    targetIp: "203.0.113.45",
    action: "block",
    triggerSource: "manual_operator",
    durationMinutes: 60,
    expiresAt: new Date("2026-12-03T19:10:00.000Z"),
    triggeredBy: USER_ID,
    createdAt: new Date("2026-12-03T18:10:00.000Z"),
    ...overrides,
  };
  return [
    row.id,
    row.organizationId,
    row.incidentId,
    row.targetIp,
    row.action,
    row.triggerSource,
    row.durationMinutes,
    row.expiresAt,
    row.triggeredBy,
    row.createdAt,
  ];
}

function makeDeliveryTuple(overrides: Partial<schema.MitigationDeliveryRow> = {}): unknown[] {
  const row: schema.MitigationDeliveryRow = {
    id: DELIVERY_ID,
    mitigationId: MITIGATION_ID,
    hostId: HOST_ID,
    status: "applied",
    errorMessage: null,
    appliedAt: new Date("2026-12-03T18:10:01.000Z"),
    updatedAt: new Date("2026-12-03T18:10:01.000Z"),
    ...overrides,
  };
  return [
    row.id,
    row.mitigationId,
    row.hostId,
    row.status,
    row.errorMessage,
    row.appliedAt,
    row.updatedAt,
  ];
}

function makeIncidentTuple(overrides: Partial<schema.IncidentRow> = {}): unknown[] {
  const row: schema.IncidentRow = {
    id: INCIDENT_ID,
    organizationId: ORG_ID,
    attackerIp: "203.0.113.45",
    status: "mitigated",
    riskScore: 92,
    severity: "critical",
    layersTouched: ["firewall", "linux_auth"],
    mitreTactics: ["TA0006"],
    mitreTechniques: ["T1110"],
    title: "Multi-layer attack activity from 203.0.113.45",
    aiStoryline: "Storyline",
    remediationSteps: ["Block 203.0.113.45"],
    analysisSource: "heuristic_fallback",
    ruleScore: 92,
    modelScore: null,
    flaggedBy: "rules",
    timelineDigest: [],
    eventCount: 4,
    firstSeenAt: new Date("2026-12-03T18:08:00.000Z"),
    lastSeenAt: new Date("2026-12-03T18:10:00.000Z"),
    resolvedAt: null,
    resolvedBy: null,
    createdAt: new Date("2026-12-03T18:09:00.000Z"),
    updatedAt: new Date("2026-12-03T18:10:00.000Z"),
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

function makeSettingsTuple(overrides: Partial<schema.OrganizationSettingsRow> = {}): unknown[] {
  const row: schema.OrganizationSettingsRow = {
    organizationId: ORG_ID,
    autoBlockEnabled: true,
    autoBlockThreshold: 90,
    defaultBlockDurationMin: 60,
    customFieldMappings: {},
    noiseFilterEnabled: true,
    noiseFilterRules: {},
    createdAt: new Date("2026-12-03T18:00:00.000Z"),
    updatedAt: new Date("2026-12-03T18:10:00.000Z"),
    ...overrides,
  };
  return [
    row.organizationId,
    row.autoBlockEnabled,
    row.autoBlockThreshold,
    row.defaultBlockDurationMin,
    row.customFieldMappings,
    row.noiseFilterEnabled,
    row.noiseFilterRules,
    row.createdAt,
    row.updatedAt,
  ];
}

function createMitigationsHarness(
  options: {
    allowlistMatch?: schema.AllowlistRow | null;
    latestMitigation?: unknown[] | null;
    insertedMitigation?: unknown[];
    updatedDelivery?: unknown[] | null;
    mitigatedIncidentRow?: unknown[] | null;
    settingsRow?: unknown[] | null;
    latestPerIpRows?: unknown[][];
    failFanOut?: boolean;
  } = {},
) {
  const queries: RecordedQuery[] = [];
  const scheduledJobs: Array<{ data: AutoUnblockJobData; expiresAt: Date }> = [];
  const publishedEvents: RealtimeEvent[] = [];

  const database = createTestDatabaseService(
    (text, values) => {
      queries.push({ text, values });

      if (text.includes("distinct on")) {
        return options.latestPerIpRows ?? [];
      }

      if (text.includes('from "organization_settings"')) {
        return options.settingsRow ? [options.settingsRow] : [];
      }

      if (text.startsWith('insert into "mitigations"')) {
        return [options.insertedMitigation ?? makeMitigationTuple()];
      }

      if (text.includes('INSERT INTO "mitigation_deliveries"')) {
        if (options.failFanOut) {
          throw new Error("simulated fan-out failure");
        }
        return [
          {
            id: DELIVERY_ID,
            mitigation_id: MITIGATION_ID,
            host_id: HOST_ID,
            status: "pending",
            error_message: null,
            applied_at: null,
            updated_at: "2026-12-03T18:10:00.000Z",
          },
        ];
      }

      if (text.startsWith('update "incidents"')) {
        return options.mitigatedIncidentRow === null
          ? []
          : [options.mitigatedIncidentRow ?? makeIncidentTuple()];
      }

      if (text.includes('from "mitigations"')) {
        return options.latestMitigation ? [options.latestMitigation] : [];
      }

      if (text.startsWith('update "mitigation_deliveries"')) {
        return options.updatedDelivery === null
          ? []
          : [options.updatedDelivery ?? makeDeliveryTuple()];
      }

      return [];
    },
    { recordTransactions: true },
  );
  const allowlists = {
    findMatchingAllowlist: () => Promise.resolve(options.allowlistMatch ?? null),
  } as unknown as AllowlistsService;
  const soarQueue = {
    scheduleAutoUnblock: (data: AutoUnblockJobData, expiresAt: Date) => {
      scheduledJobs.push({ data, expiresAt });
      return Promise.resolve(`unblock-${data.mitigationId}`);
    },
  } as unknown as SoarQueueService;

  const realtimeBus = new RealtimeBusService({
    getClient: () => null,
    createBlockingClient: () => null,
  } as unknown as RedisService);
  realtimeBus.subscribe((event) => {
    publishedEvents.push(event);
  });

  const hosts = new HostsService(database);
  const logs = new LogsService(database);
  const settings = new SettingsService(database);
  const incidents = new IncidentsService(
    database,
    logs,
    { getProfile: () => Promise.resolve(null) } as unknown as IpProfileService,
    realtimeBus,
  );

  const service = new MitigationsService(
    database,
    allowlists,
    hosts,
    incidents,
    settings,
    soarQueue,
    realtimeBus,
  );
  const controller = new MitigationsController(service);

  return { service, controller, queries, scheduledJobs, publishedEvents };
}

describe("MitigationsService & MitigationsController", () => {
  const analyst: VerifiedUserAuth = {
    userId: USER_ID,
    email: "analyst@cyberledger.dev",
    organizationId: ORG_ID,
    role: "analyst",
  };

  it("blocks an IP across all org hosts atomically, marks open incident mitigated via IncidentsService with incident:upserted, schedules auto-unblock, and publishes mitigation:created", async () => {
    const { controller, queries, scheduledJobs, publishedEvents } = createMitigationsHarness();

    const result = await controller.block(analyst, {
      target_ip: "203.0.113.45",
      incident_id: INCIDENT_ID,
      duration_minutes: 60,
    });

    expect(result.mitigation.id).toBe(MITIGATION_ID);
    expect(result.deliveries).toHaveLength(1);
    expect(result.deliveries[0]?.hostId).toBe(HOST_ID);
    expect(result.deliveries[0]?.status).toBe("pending");

    const fanOutQuery = queries.find((q) => q.text.includes('INSERT INTO "mitigation_deliveries"'));
    expect(fanOutQuery?.text).toContain(
      'FROM (SELECT "hosts"."id" AS "id" FROM "hosts" WHERE "hosts"."organization_id" = $2) AS org_hosts',
    );
    expect(fanOutQuery?.values).toEqual([MITIGATION_ID, ORG_ID]);
    expect(queries.some((q) => q.text.startsWith('update "incidents" set "status"'))).toBe(true);
    expect(scheduledJobs).toHaveLength(1);
    expect(scheduledJobs[0]?.data.mitigationId).toBe(MITIGATION_ID);
    expect(publishedEvents.map((event) => event.type)).toEqual([
      "incident:upserted",
      "mitigation:created",
    ]);
    expect(publishedEvents[0]).toMatchObject({
      type: "incident:upserted",
      created: false,
      incident: { id: INCIDENT_ID, status: "mitigated" },
    });
  });

  it("does not emit incident:upserted when blocking an incident that is not open, and reads default duration from SettingsService", async () => {
    const { controller, queries, publishedEvents } = createMitigationsHarness({
      mitigatedIncidentRow: null,
      settingsRow: makeSettingsTuple({ defaultBlockDurationMin: 120 }),
      insertedMitigation: makeMitigationTuple({ durationMinutes: 120 }),
    });

    const result = await controller.block(analyst, {
      target_ip: "203.0.113.45",
      incident_id: INCIDENT_ID,
    });

    expect(result.mitigation.durationMinutes).toBe(120);
    expect(queries[0]?.text).toContain('from "organization_settings"');
    const insertMitigation = queries.find((q) => q.text.startsWith('insert into "mitigations"'));
    expect(insertMitigation?.values).toContain(120);
    expect(publishedEvents.map((event) => event.type)).toEqual(["mitigation:created"]);
  });

  it("refuses manual block on allowlisted IP with 409 Conflict and skips auto-SOAR cleanly", async () => {
    const allowlistRow: schema.AllowlistRow = {
      id: "019a4f30-7c1b-7000-8000-000000000301",
      organizationId: ORG_ID,
      cidr: "203.0.113.0/24",
      label: "Office Gateway",
      createdBy: USER_ID,
      createdAt: new Date("2026-12-03T18:00:00.000Z"),
    };

    const { service, controller, queries } = createMitigationsHarness({
      allowlistMatch: allowlistRow,
    });

    await expect(controller.block(analyst, { target_ip: "203.0.113.45" })).rejects.toBeInstanceOf(
      ConflictException,
    );

    const autoResult = await service.triggerAutoBlock({
      organizationId: ORG_ID,
      incidentId: INCIDENT_ID,
      targetIp: "203.0.113.45",
      durationMinutes: 60,
    });
    expect(autoResult).toEqual({ blocked: false, reason: "allowlisted" });
    expect(queries).toHaveLength(0);
  });

  it("skips duplicate auto-SOAR blocks when an active block already exists", async () => {
    const { service, queries } = createMitigationsHarness({
      latestPerIpRows: [makeMitigationTuple({ expiresAt: new Date("2026-12-03T19:10:00.000Z") })],
    });

    const autoResult = await service.triggerAutoBlock({
      organizationId: ORG_ID,
      incidentId: INCIDENT_ID,
      targetIp: "203.0.113.45",
      durationMinutes: 60,
    });

    expect(autoResult).toEqual({ blocked: false, reason: "already_blocked" });
    expect(queries).toHaveLength(1);
    // Same predicate as the backfill: the IP's latest row is an unexpired block.
    expect(queries[0]?.text).toContain('distinct on ("mitigations"."target_ip")');
  });

  it("backfills a host's deliveries for the org's live blocks and leaves existing ones alone", async () => {
    const { service, queries } = createMitigationsHarness();

    await service.backfillActiveBlockDeliveries(ORG_ID, HOST_ID);

    const backfill = queries.find((q) => q.text.includes('INSERT INTO "mitigation_deliveries"'));
    expect(backfill?.text).toContain('distinct on ("mitigations"."target_ip")');
    expect(backfill?.text).toContain('ON CONFLICT ("mitigation_id", "host_id") DO NOTHING');
    expect(backfill?.values).toEqual(expect.arrayContaining([HOST_ID, ORG_ID, "block"]));
  });

  it("processes delayed auto-unblock only when the timed block was not superseded", async () => {
    const superseded = createMitigationsHarness({
      latestMitigation: makeMitigationTuple({ id: "019a4f30-7c1b-7000-8000-000000000999" }),
    });
    expect(
      await superseded.service.processAutoUnblock({
        organizationId: ORG_ID,
        mitigationId: MITIGATION_ID,
        targetIp: "203.0.113.45",
        incidentId: INCIDENT_ID,
      }),
    ).toBeNull();

    const active = createMitigationsHarness({
      latestMitigation: makeMitigationTuple({ id: MITIGATION_ID, action: "block" }),
      insertedMitigation: makeMitigationTuple({
        id: "019a4f30-7c1b-7000-8000-000000000502",
        action: "unblock",
        triggerSource: "auto_expiry",
        durationMinutes: null,
        expiresAt: null,
      }),
    });
    const unblocked = await active.service.processAutoUnblock({
      organizationId: ORG_ID,
      mitigationId: MITIGATION_ID,
      targetIp: "203.0.113.45",
      incidentId: INCIDENT_ID,
    });
    expect(unblocked?.mitigation.action).toBe("unblock");
    expect(unblocked?.mitigation.triggerSource).toBe("auto_expiry");
    expect(active.publishedEvents.map((event) => event.type)).toContain("mitigation:created");
  });

  it("reopens the mitigated incident when its block expires, so auto-block can fire again", async () => {
    const { service, queries, publishedEvents } = createMitigationsHarness({
      latestMitigation: makeMitigationTuple({ id: MITIGATION_ID, action: "block" }),
      insertedMitigation: makeMitigationTuple({
        id: "019a4f30-7c1b-7000-8000-000000000502",
        action: "unblock",
        triggerSource: "auto_expiry",
        durationMinutes: null,
        expiresAt: null,
      }),
      mitigatedIncidentRow: makeIncidentTuple({ status: "open" }),
    });

    await service.processAutoUnblock({
      organizationId: ORG_ID,
      mitigationId: MITIGATION_ID,
      targetIp: "203.0.113.45",
      incidentId: INCIDENT_ID,
    });

    const reopen = queries.find((q) => q.text.startsWith('update "incidents"'));
    expect(reopen?.values).toContain("open");
    expect(reopen?.values).toContain("mitigated");
    expect(publishedEvents.map((event) => event.type)).toEqual([
      "incident:upserted",
      "mitigation:created",
    ]);
    expect(publishedEvents[0]).toMatchObject({ incident: { id: INCIDENT_ID, status: "open" } });
  });

  it("leaves the incident mitigated after a manual unblock, so auto-block does not override the operator", async () => {
    const { controller, queries, publishedEvents } = createMitigationsHarness({
      insertedMitigation: makeMitigationTuple({ action: "unblock", expiresAt: null }),
    });

    await controller.unblock(analyst, { target_ip: "203.0.113.45", incident_id: INCIDENT_ID });

    expect(queries.some((q) => q.text.startsWith('update "incidents"'))).toBe(false);
    expect(publishedEvents.map((event) => event.type)).toEqual(["mitigation:created"]);
  });

  it("expireDueBlocks unblocks every IP whose latest row is a block past expiry plus grace", async () => {
    const now = new Date("2026-12-03T20:00:00.000Z");
    const { service, queries, publishedEvents } = createMitigationsHarness({
      latestPerIpRows: [makeMitigationTuple({ expiresAt: new Date("2026-12-03T19:10:00.000Z") })],
      insertedMitigation: makeMitigationTuple({
        id: "019a4f30-7c1b-7000-8000-000000000502",
        action: "unblock",
        triggerSource: "auto_expiry",
        durationMinutes: null,
        expiresAt: null,
      }),
    });

    expect(await service.expireDueBlocks(now)).toBe(1);

    const sweep = queries.find((q) => q.text.includes("distinct on"));
    // Five minutes of grace, so the per-block delayed job normally wins.
    expect(sweep?.values).toContain("2026-12-03T19:55:00.000Z");
    const unblock = queries.find((q) => q.text.startsWith('insert into "mitigations"'));
    expect(unblock?.values).toEqual(
      expect.arrayContaining([ORG_ID, "203.0.113.45", "unblock", "auto_expiry"]),
    );
    expect(publishedEvents.map((event) => event.type)).toContain("mitigation:created");
  });

  it("expireDueBlocks writes nothing when no block is due", async () => {
    const { service, queries } = createMitigationsHarness({ latestPerIpRows: [] });

    expect(await service.expireDueBlocks(new Date("2026-12-03T20:00:00.000Z"))).toBe(0);
    expect(queries.some((q) => q.text.startsWith('insert into "mitigations"'))).toBe(false);
  });

  it("rolls back the block row when fan-out fails, so a retry is not skipped as already blocked", async () => {
    const { controller, queries, scheduledJobs, publishedEvents } = createMitigationsHarness({
      failFanOut: true,
    });

    await expect(
      controller.block(analyst, { target_ip: "203.0.113.45", duration_minutes: 60 }),
    ).rejects.toThrow();

    const texts = queries.map((q) => q.text);
    const insertAt = texts.findIndex((text) => text.startsWith('insert into "mitigations"'));
    expect(texts.lastIndexOf("begin", insertAt)).toBeGreaterThanOrEqual(0);
    expect(texts.at(-1)).toBe("rollback");
    expect(scheduledJobs).toEqual([]);
    expect(publishedEvents).toEqual([]);
  });

  it("auto-unblocks with the block row's incident, which a telemetry reset may have cleared", async () => {
    const { service, queries } = createMitigationsHarness({
      latestMitigation: makeMitigationTuple({
        id: MITIGATION_ID,
        action: "block",
        incidentId: null,
      }),
      insertedMitigation: makeMitigationTuple({
        id: "019a4f30-7c1b-7000-8000-000000000502",
        action: "unblock",
        triggerSource: "auto_expiry",
        incidentId: null,
        expiresAt: null,
      }),
    });

    await service.processAutoUnblock({
      organizationId: ORG_ID,
      mitigationId: MITIGATION_ID,
      targetIp: "203.0.113.45",
      incidentId: INCIDENT_ID,
    });

    const unblock = queries.find((q) => q.text.startsWith('insert into "mitigations"'));
    expect(unblock?.values).not.toContain(INCIDENT_ID);
    expect(queries.some((q) => q.text.startsWith('update "incidents"'))).toBe(false);
  });

  it("records agent delivery outcomes with org scoping and enforces viewer RBAC and boundary validation", async () => {
    const { service, controller, queries, publishedEvents } = createMitigationsHarness();

    const updated = await service.recordDeliveryOutcome(ORG_ID, HOST_ID, MITIGATION_ID, {
      status: "applied",
    });
    expect(updated?.status).toBe("applied");
    expect(queries[0]?.text).toContain('update "mitigation_deliveries"');
    expect(queries[0]?.text).toContain("EXISTS (SELECT 1 FROM");
    expect(publishedEvents[0]?.type).toBe("mitigation:delivery_updated");

    const viewer: VerifiedUserAuth = { ...analyst, role: "viewer" };
    await expect(controller.block(viewer, { target_ip: "203.0.113.45" })).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(controller.unblock(viewer, { target_ip: "203.0.113.45" })).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(controller.block(analyst, { target_ip: "invalid-ip" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });
});
