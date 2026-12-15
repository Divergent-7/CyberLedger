import { describe, expect, it } from "bun:test";

import { BadRequestException } from "@nestjs/common";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { LogsController } from "./logs.controller.js";
import { LogsService } from "./logs.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "33333333-3333-4333-8333-333333333333";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";
const INCIDENT_ID = "019a4f30-7c1b-7000-8000-000000000010";
const LOG_ID = "019a4f30-7c1b-7000-8000-000000000101";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function makeLogTuple(overrides: Partial<schema.NormalizedLogRow> = {}): unknown[] {
  const row: schema.NormalizedLogRow = {
    id: LOG_ID,
    organizationId: ORG_ID,
    hostId: HOST_ID,
    incidentId: INCIDENT_ID,
    timestamp: new Date("2026-12-03T18:10:00.000Z"),
    ingestedAt: new Date("2026-12-03T18:10:01.000Z"),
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
    rawMessage: "POST /api/login 401 from 203.0.113.45",
    rawData: { path: "/api/login" },
    ...overrides,
  };

  return [
    row.id,
    row.organizationId,
    row.hostId,
    row.incidentId,
    row.timestamp,
    row.ingestedAt,
    row.sourceLayer,
    row.serviceName,
    row.srcIp,
    row.srcPort,
    row.dstIp,
    row.dstPort,
    row.username,
    row.httpMethod,
    row.endpoint,
    row.statusCode,
    row.action,
    row.outcome,
    row.severityInitial,
    row.rawMessage,
    row.rawData,
  ];
}

function createLogsHarness(options: { rows?: unknown[][]; total?: number } = {}) {
  const queries: RecordedQuery[] = [];
  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });
      if (queryConfig.text.includes("count(*)::int")) {
        return Promise.resolve({
          rows: [[options.total ?? options.rows?.length ?? 0]],
          fields: [],
        });
      }
      return Promise.resolve({ rows: options.rows ?? [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  const service = new LogsService(database);
  const controller = new LogsController(service);
  return { service, controller, queries };
}

describe("LogsService & LogsController", () => {
  const analyst: VerifiedUserAuth = {
    userId: USER_ID,
    email: "analyst@cyberledger.dev",
    organizationId: ORG_ID,
    role: "analyst",
  };

  it("queries normalized_logs scoped by organization with all filters, escaped search, and pagination", async () => {
    const { controller, queries } = createLogsHarness({
      rows: [makeLogTuple()],
      total: 42,
    });

    const response = await controller.list(analyst, {
      source_layer: "nginx",
      src_ip: "203.0.113.45",
      host_id: HOST_ID,
      incident_id: INCIDENT_ID,
      outcome: "failure",
      search: "admin_100%",
      from: "2026-12-03T18:00:00.000Z",
      to: "2026-12-03T19:00:00.000Z",
      limit: "25",
      offset: "5",
    });

    expect(response.logs).toHaveLength(1);
    expect(response.logs[0]?.id).toBe(LOG_ID);
    expect(response.total).toBe(42);
    expect(response.limit).toBe(25);
    expect(response.offset).toBe(5);

    const selectQuery = queries.find((q) =>
      q.text.includes('order by "normalized_logs"."timestamp" desc'),
    );
    const countQuery = queries.find((q) => q.text.includes("count(*)::int"));
    expect(selectQuery).toBeDefined();
    expect(countQuery).toBeDefined();

    expect(selectQuery?.text).toContain('"normalized_logs"."organization_id" =');
    expect(selectQuery?.text).toContain('"normalized_logs"."source_layer" =');
    expect(selectQuery?.text).toContain('"normalized_logs"."src_ip" =');
    expect(selectQuery?.text).toContain('"normalized_logs"."host_id" =');
    expect(selectQuery?.text).toContain('"normalized_logs"."incident_id" =');
    expect(selectQuery?.text).toContain('"normalized_logs"."outcome" =');
    expect(selectQuery?.text).toContain('"normalized_logs"."timestamp" >=');
    expect(selectQuery?.text).toContain('"normalized_logs"."timestamp" <=');
    expect(selectQuery?.text).toContain("ilike");
    expect(selectQuery?.values).toContain("%admin\\_100\\%%");
    expect(selectQuery?.values).toContain(25);
    expect(selectQuery?.values).toContain(5);
  });

  it("uses sensible defaults when no optional filters are supplied", async () => {
    const { controller, queries } = createLogsHarness({ rows: [], total: 0 });

    const response = await controller.list(analyst, {});
    expect(response).toEqual({ logs: [], total: 0, limit: 50, offset: 0 });
    const selectQuery = queries.find((q) =>
      q.text.includes('order by "normalized_logs"."timestamp" desc'),
    );
    expect(selectQuery?.values).toEqual([ORG_ID, 50]);
  });

  it("rejects invalid filter inputs at the controller boundary", async () => {
    const { controller } = createLogsHarness();

    await expect(controller.list(analyst, { source_layer: "invalid" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(controller.list(analyst, { src_ip: "999.0.0.1" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(controller.list(analyst, { host_id: "not-a-uuid" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(controller.list(analyst, { from: "not-a-date" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(
      controller.list(analyst, {
        from: "2026-12-03T20:00:00.000Z",
        to: "2026-12-03T18:00:00.000Z",
      }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(controller.list(analyst, { limit: "500" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });
});
