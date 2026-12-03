import { describe, expect, it } from "bun:test";

import { BadRequestException, ConflictException, ForbiddenException } from "@nestjs/common";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import type { AllowlistsService } from "../allowlists/allowlists.service.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import type { RealtimeEvent } from "../realtime/realtime.events.js";
import type { RedisService } from "../redis/redis.service.js";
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

function createMitigationsHarness(
  options: {
    allowlistMatch?: schema.AllowlistRow | null;
    latestMitigation?: unknown[] | null;
    activeBlockRow?: [schema.MitigationRow["action"], Date | null] | null;
    insertedMitigation?: unknown[];
    updatedDelivery?: unknown[] | null;
  } = {},
) {
  const queries: RecordedQuery[] = [];
  const scheduledJobs: Array<{ data: AutoUnblockJobData; expiresAt: Date }> = [];
  const publishedEvents: RealtimeEvent[] = [];

  const fakePool = {
    query(queryConfig: { text: string; rowMode?: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });

      if (queryConfig.text.startsWith('insert into "mitigations"')) {
        return Promise.resolve({
          rows: [options.insertedMitigation ?? makeMitigationTuple()],
          fields: [],
        });
      }

      if (queryConfig.text.includes('INSERT INTO "mitigation_deliveries"')) {
        return Promise.resolve({
          rows: [
            {
              id: DELIVERY_ID,
              mitigation_id: MITIGATION_ID,
              host_id: HOST_ID,
              status: "pending",
              error_message: null,
              applied_at: null,
              updated_at: "2026-12-03T18:10:00.000Z",
            },
          ],
          fields: [],
        });
      }

      if (queryConfig.text.startsWith('select "action", "expires_at" from "mitigations"')) {
        return Promise.resolve({
          rows: options.activeBlockRow ? [options.activeBlockRow] : [],
          fields: [],
        });
      }

      if (queryConfig.text.includes('from "mitigations"')) {
        return Promise.resolve({
          rows: options.latestMitigation ? [options.latestMitigation] : [],
          fields: [],
        });
      }

      if (queryConfig.text.startsWith('update "mitigation_deliveries"')) {
        return Promise.resolve({
          rows:
            options.updatedDelivery === null
              ? []
              : [options.updatedDelivery ?? makeDeliveryTuple()],
          fields: [],
        });
      }

      return Promise.resolve({ rows: [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  const allowlists = {
    findMatchingAllowlist: () => Promise.resolve(options.allowlistMatch ?? null),
  } as unknown as AllowlistsService;
  const soarQueue = {
    scheduleAutoUnblock: (data: AutoUnblockJobData, expiresAt: Date) => {
      scheduledJobs.push({ data, expiresAt });
      return Promise.resolve(`unblock:${data.mitigationId}`);
    },
  } as unknown as SoarQueueService;

  const realtimeBus = new RealtimeBusService({
    getClient: () => null,
    createBlockingClient: () => null,
  } as unknown as RedisService);
  realtimeBus.subscribe((event) => {
    publishedEvents.push(event);
  });

  const service = new MitigationsService(database, allowlists, soarQueue, realtimeBus);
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

  it("blocks an IP across all org hosts, updates open incident, schedules auto-unblock, and publishes realtime event", async () => {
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

    expect(queries.some((q) => q.text.includes('INSERT INTO "mitigation_deliveries"'))).toBe(true);
    expect(queries.some((q) => q.text.startsWith('update "incidents" set "status"'))).toBe(true);
    expect(scheduledJobs).toHaveLength(1);
    expect(scheduledJobs[0]?.data.mitigationId).toBe(MITIGATION_ID);
    expect(publishedEvents).toHaveLength(1);
    expect(publishedEvents[0]?.type).toBe("mitigation:created");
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
      activeBlockRow: ["block", new Date("2026-12-03T19:10:00.000Z")],
    });

    const autoResult = await service.triggerAutoBlock({
      organizationId: ORG_ID,
      incidentId: INCIDENT_ID,
      targetIp: "203.0.113.45",
      durationMinutes: 60,
    });

    expect(autoResult).toEqual({ blocked: false, reason: "already_blocked" });
    expect(queries).toHaveLength(1);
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
    expect(active.publishedEvents[0]?.type).toBe("mitigation:created");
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
