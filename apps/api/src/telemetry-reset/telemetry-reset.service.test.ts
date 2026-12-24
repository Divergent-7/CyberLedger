import { describe, expect, it } from "bun:test";

import { ForbiddenException } from "@nestjs/common";
import type { Redis } from "ioredis";

import type { AllowlistsService } from "../allowlists/allowlists.service.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { HostsService } from "../hosts/hosts.service.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { LogsService } from "../logs/logs.service.js";
import type { RealtimeBusService } from "../realtime/realtime-bus.service.js";
import type { RedisService } from "../redis/redis.service.js";
import { SettingsService } from "../settings/settings.service.js";
import { MitigationsService } from "../soar/mitigations.service.js";
import type { SoarQueueService } from "../soar/soar.queue.js";
import { TelemetryResetController } from "./telemetry-reset.controller.js";
import { TelemetryResetService } from "./telemetry-reset.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG_ID = "99999999-9999-4999-8999-999999999999";
const USER_ID = "33333333-3333-4333-8333-333333333333";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function createResetHarness(options: { failOnIncidentsDelete?: boolean } = {}) {
  const queries: RecordedQuery[] = [];
  const redisKeys = new Set<string>([
    `ip_profile:${ORG_ID}:203.0.113.45`,
    `ip_profile:${ORG_ID}:203.0.113.45:layers`,
    `ip_profile:${OTHER_ORG_ID}:198.51.100.10`,
  ]);

  const database = createTestDatabaseService(
    (text, values) => {
      queries.push({ text, values });

      if (text.startsWith('delete from "normalized_logs"')) {
        return [["019a4f30-7c1b-7000-8000-000000000001"], ["019a4f30-7c1b-7000-8000-000000000002"]];
      }
      if (text.startsWith('delete from "mitigations"')) {
        return [["019a4f30-7c1b-7000-8000-000000000501"]];
      }
      if (text.startsWith('delete from "incidents"')) {
        if (options.failOnIncidentsDelete) {
          throw new Error("simulated DB failure");
        }
        return [["019a4f30-7c1b-7000-8000-000000000010"]];
      }
      return [];
    },
    { recordTransactions: true },
  );

  const redisClient = {
    scan(_cursor: string, _match: string, pattern: string) {
      const prefix = pattern.replace(/\*$/, "");
      const matching = [...redisKeys].filter((key) => key.startsWith(prefix));
      return Promise.resolve(["0", matching] as [string, string[]]);
    },
    del(...keys: string[]) {
      let count = 0;
      for (const key of keys) {
        if (redisKeys.delete(key)) {
          count += 1;
        }
      }
      return Promise.resolve(count);
    },
  } as unknown as Redis;

  const redisService = { getClient: () => redisClient } as unknown as RedisService;
  const ipProfiles = new IpProfileService(redisService);
  const logs = new LogsService(database);
  const hosts = new HostsService(database);
  const settings = new SettingsService(database);
  const incidents = new IncidentsService(database, logs, ipProfiles);
  const mitigations = new MitigationsService(
    database,
    {} as AllowlistsService,
    hosts,
    incidents,
    settings,
    {} as SoarQueueService,
    {} as RealtimeBusService,
  );
  const service = new TelemetryResetService(database, logs, mitigations, incidents, ipProfiles);
  const controller = new TelemetryResetController(service);

  return { service, controller, queries, redisKeys };
}

describe("TelemetryResetService & TelemetryResetController", () => {
  const admin: VerifiedUserAuth = {
    userId: USER_ID,
    email: "admin@cyberledger.dev",
    organizationId: ORG_ID,
    role: "admin",
  };

  it("deletes org logs, incidents, and mitigations (except each IP's live block) in one transaction and clears org IP profiles", async () => {
    const { controller, queries, redisKeys } = createResetHarness();

    const result = await controller.resetTelemetry(admin);

    expect(result).toEqual({
      cleared: true,
      logsDeleted: 2,
      incidentsDeleted: 1,
      mitigationsDeleted: 1,
    });

    expect(queries.map((q) => q.text)).toEqual([
      "begin",
      'delete from "normalized_logs" where "normalized_logs"."organization_id" = $1 returning "id"',
      expect.stringMatching(/^delete from "mitigations" where /),
      'delete from "incidents" where "incidents"."organization_id" = $1 returning "id"',
      "commit",
    ]);
    expect(queries[1]?.values).toEqual([ORG_ID]);
    expect(queries[3]?.values).toEqual([ORG_ID]);

    // Hosts still apply each IP's latest block, so its row stays for the unblock to find.
    const deleteMitigations = queries[2];
    expect(deleteMitigations?.text).toContain("not in");
    expect(deleteMitigations?.text).toContain('distinct on ("mitigations"."target_ip")');
    expect(deleteMitigations?.values).toContain("block");
    expect(deleteMitigations?.values.filter((value) => value === ORG_ID)).toHaveLength(2);

    expect([...redisKeys]).toEqual([`ip_profile:${OTHER_ORG_ID}:198.51.100.10`]);
  });

  it("rolls back the transaction and leaves Redis IP profiles untouched on DB failure", async () => {
    const { controller, queries, redisKeys } = createResetHarness({ failOnIncidentsDelete: true });

    await expect(controller.resetTelemetry(admin)).rejects.toThrow(
      'Failed query: delete from "incidents"',
    );

    expect(queries[0]?.text).toBe("begin");
    expect(queries.at(-1)?.text).toBe("rollback");
    expect(redisKeys.size).toBe(3);
  });

  it("enforces owner/admin RBAC before touching Postgres or Redis", async () => {
    const { controller, queries, redisKeys } = createResetHarness();

    for (const role of ["member", "analyst", "viewer"]) {
      await expect(controller.resetTelemetry({ ...admin, role })).rejects.toBeInstanceOf(
        ForbiddenException,
      );
    }

    expect(queries).toHaveLength(0);
    expect(redisKeys.size).toBe(3);
  });
});
