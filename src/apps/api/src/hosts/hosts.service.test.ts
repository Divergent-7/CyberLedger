import { describe, expect, it } from "bun:test";

import { BadRequestException, ForbiddenException, NotFoundException } from "@nestjs/common";
import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { IngestBatchSchema } from "../ingest/ingest.schema.js";
import { HostsController } from "./hosts.controller.js";
import {
  HOST_STALE_AFTER_MS,
  HostsService,
  normalizeHostKey,
  resolveEffectiveHostStatus,
} from "./hosts.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "33333333-3333-4333-8333-333333333333";
const HOST_ID = "019a4f30-7c1b-7000-8000-000000000001";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function makeHostTuple(overrides: Partial<schema.HostRow> = {}): unknown[] {
  const row: schema.HostRow = {
    id: HOST_ID,
    organizationId: ORG_ID,
    hostKey: "prod-edge-01",
    hostname: "Prod-Edge-01.Internal",
    ipAddress: "10.0.1.12",
    osInfo: "Ubuntu 24.04 LTS",
    agentVersion: "0.1.0",
    status: "online",
    lastLogAt: new Date("2026-12-03T18:10:00.000Z"),
    lastSeenAt: new Date("2026-12-03T18:10:05.000Z"),
    createdAt: new Date("2026-12-03T18:00:00.000Z"),
    ...overrides,
  };
  return [
    row.id,
    row.organizationId,
    row.hostKey,
    row.hostname,
    row.ipAddress,
    row.osInfo,
    row.agentVersion,
    row.status,
    row.lastLogAt,
    row.lastSeenAt,
    row.createdAt,
  ];
}

function createHostsHarness(listRows: unknown[][] = [], deleteRows: unknown[][] = []) {
  const queries: RecordedQuery[] = [];
  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });
      if (queryConfig.text.startsWith('insert into "hosts"')) {
        return Promise.resolve({ rows: [[HOST_ID]], fields: [] });
      }
      if (queryConfig.text.startsWith('select "id", "organization_id"')) {
        return Promise.resolve({ rows: listRows, fields: [] });
      }
      if (queryConfig.text.startsWith('delete from "hosts"')) {
        return Promise.resolve({ rows: deleteRows, fields: [] });
      }
      return Promise.resolve({ rows: [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  const service = new HostsService(database);
  const controller = new HostsController(service);
  return { database, service, controller, queries };
}

describe("HostsService & HostsController", () => {
  it("normalizes mixed-case hostKey identically across ingest and realtime registration", async () => {
    expect(normalizeHostKey("  Prod-Edge-01  ")).toBe("prod-edge-01");

    const parsedBatch = IngestBatchSchema.parse({
      hostname: "Prod-Edge-01.Internal",
      host_key: "Prod-Edge-01",
      source_layer: "nginx",
      events: ["GET / HTTP/1.1 200"],
    });
    expect(parsedBatch.hostKey).toBe("prod-edge-01");

    const { service, queries } = createHostsHarness();

    const ingestHostId = await service.upsertFromIngest({
      organizationId: ORG_ID,
      hostKey: "  Prod-Edge-01 ",
      hostname: "Prod-Edge-01.Internal",
      ipAddress: "10.0.1.12",
      osInfo: "Ubuntu 24.04",
      agentVersion: "0.1.0",
      lastLogAt: new Date("2026-12-03T18:10:00.000Z"),
    });

    const realtimeHost = await service.registerAgentOnline({
      organizationId: ORG_ID,
      hostKey: "PROD-EDGE-01",
      hostname: "Prod-Edge-01.Internal",
      ipAddress: "10.0.1.12",
      osInfo: "Ubuntu 24.04",
      agentVersion: "0.1.0",
    });

    expect(ingestHostId).toBe(HOST_ID);
    expect(realtimeHost).toEqual({
      id: HOST_ID,
      hostKey: "prod-edge-01",
      hostname: "Prod-Edge-01.Internal",
    });

    expect(queries[0]?.text).toContain('insert into "hosts"');
    expect(queries[0]?.text).toContain('on conflict ("organization_id","host_key") do update');
    expect(queries[0]?.values[1]).toBe("prod-edge-01");

    expect(queries[1]?.text).toContain('insert into "hosts"');
    expect(queries[1]?.text).toContain('on conflict ("organization_id","host_key") do update');
    expect(queries[1]?.values[1]).toBe("prod-edge-01");
    expect(queries[1]?.values[6]).toBe("online");
  });

  it("lists organization hosts via HostsController and updates heartbeat/offline status scoped by org", async () => {
    const { service, controller, queries } = createHostsHarness([makeHostTuple()]);
    const auth: VerifiedUserAuth = {
      userId: USER_ID,
      email: "analyst@cyberledger.dev",
      organizationId: ORG_ID,
      role: "analyst",
    };

    const response = await controller.list(auth);
    expect(response.hosts).toHaveLength(1);
    expect(response.hosts[0]?.hostKey).toBe("prod-edge-01");
    expect(queries[0]?.text).toContain(
      'order by "hosts"."status" asc, "hosts"."last_seen_at" desc, "hosts"."hostname" asc',
    );
    expect(queries[0]?.values).toEqual([ORG_ID]);

    await service.touchHeartbeat(ORG_ID, HOST_ID);
    expect(queries[1]?.text).toContain('update "hosts" set "status" = $1, "last_seen_at" = NOW()');
    expect(queries[1]?.values).toEqual(["online", HOST_ID, ORG_ID]);

    await service.markOffline(ORG_ID, HOST_ID);
    expect(queries[2]?.text).toContain('update "hosts" set "status" = $1, "last_seen_at" = NOW()');
    expect(queries[2]?.values).toEqual(["offline", HOST_ID, ORG_ID]);
  });

  it("exposes a parameterized orgHostIdsSubquery for single-statement atomic SQL composition", async () => {
    const { database, service, queries } = createHostsHarness();
    const subquery = service.orgHostIdsSubquery(ORG_ID);
    await database.db.execute(sql`SELECT org_hosts."id" FROM (${subquery}) AS org_hosts`);

    expect(queries[0]?.text).toBe(
      'SELECT org_hosts."id" FROM (SELECT "hosts"."id" AS "id" FROM "hosts" WHERE "hosts"."organization_id" = $1) AS org_hosts',
    );
    expect(queries[0]?.values).toEqual([ORG_ID]);
  });

  it("treats stale online hosts as offline and sorts live online hosts first", async () => {
    const now = Date.now();
    const staleDate = new Date(now - HOST_STALE_AFTER_MS - 60_000);
    const freshDate = new Date(now - 10_000);

    const staleTuple = makeHostTuple({
      id: "019a4f30-7c1b-7000-8000-000000000002",
      hostKey: "stale-host",
      hostname: "stale-host",
      status: "online",
      lastSeenAt: staleDate,
    });
    const freshTuple = makeHostTuple({
      id: HOST_ID,
      hostKey: "fresh-host",
      hostname: "fresh-host",
      status: "online",
      lastSeenAt: freshDate,
    });

    const { controller } = createHostsHarness([staleTuple, freshTuple]);
    const auth: VerifiedUserAuth = {
      userId: USER_ID,
      email: "owner@cyberledger.dev",
      organizationId: ORG_ID,
      role: "owner",
    };

    const res = await controller.list(auth);
    expect(res.hosts.map((h) => [h.hostKey, h.status])).toEqual([
      ["fresh-host", "online"],
      ["stale-host", "offline"],
    ]);

    const helperResult = resolveEffectiveHostStatus(
      {
        id: HOST_ID,
        organizationId: ORG_ID,
        hostKey: "h",
        hostname: "h",
        ipAddress: null,
        osInfo: null,
        agentVersion: null,
        status: "online",
        lastLogAt: null,
        lastSeenAt: null,
        createdAt: new Date(now),
      },
      now,
    );
    expect(helperResult.status).toBe("offline");
  });

  it("deletes a host scoped by org for owner/admin and rejects unauthorized or invalid requests", async () => {
    const deletedTuple = makeHostTuple({ status: "offline" });
    const { controller, queries } = createHostsHarness([], [deletedTuple]);
    const ownerAuth: VerifiedUserAuth = {
      userId: USER_ID,
      email: "owner@cyberledger.dev",
      organizationId: ORG_ID,
      role: "owner",
    };
    const memberAuth: VerifiedUserAuth = {
      ...ownerAuth,
      role: "member",
    };

    const res = await controller.remove(ownerAuth, HOST_ID);
    expect(res.host.id).toBe(HOST_ID);
    expect(queries[0]?.text).toContain('delete from "hosts"');
    expect(queries[0]?.values).toEqual([HOST_ID, ORG_ID]);

    await expect(controller.remove(memberAuth, HOST_ID)).rejects.toThrow(ForbiddenException);
    await expect(controller.remove(ownerAuth, "not-a-uuid")).rejects.toThrow(BadRequestException);

    const emptyHarness = createHostsHarness([], []);
    await expect(emptyHarness.controller.remove(ownerAuth, HOST_ID)).rejects.toThrow(
      NotFoundException,
    );
  });
});
