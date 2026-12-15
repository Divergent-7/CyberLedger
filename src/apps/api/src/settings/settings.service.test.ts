import { describe, expect, it } from "bun:test";

import { BadRequestException, ForbiddenException } from "@nestjs/common";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { SettingsController } from "./settings.controller.js";
import { DEFAULT_ORGANIZATION_SETTINGS, SettingsService } from "./settings.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "33333333-3333-4333-8333-333333333333";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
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

function createSettingsHarness(options: { selectRows?: unknown[][]; upsertRow?: unknown[] } = {}) {
  const queries: RecordedQuery[] = [];
  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });
      if (queryConfig.text.startsWith('insert into "organization_settings"')) {
        return Promise.resolve({
          rows: [options.upsertRow ?? makeSettingsTuple()],
          fields: [],
        });
      }
      return Promise.resolve({ rows: options.selectRows ?? [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  const service = new SettingsService(database);
  const controller = new SettingsController(service);
  return { service, controller, queries };
}

describe("SettingsService & SettingsController", () => {
  const admin: VerifiedUserAuth = {
    userId: USER_ID,
    email: "admin@cyberledger.dev",
    organizationId: ORG_ID,
    role: "admin",
  };

  it("returns default organization settings when no row has been persisted yet", async () => {
    const { controller, queries } = createSettingsHarness({ selectRows: [] });

    const settings = await controller.get({ ...admin, role: "viewer" });
    expect(settings).toEqual({
      organizationId: ORG_ID,
      ...DEFAULT_ORGANIZATION_SETTINGS,
      createdAt: null,
      updatedAt: null,
    });
    expect(queries[0]?.text).toContain('from "organization_settings"');
    expect(queries[0]?.values).toEqual([ORG_ID, 1]);
  });

  it("returns persisted settings when a row exists", async () => {
    const { controller } = createSettingsHarness({
      selectRows: [
        makeSettingsTuple({
          autoBlockEnabled: false,
          autoBlockThreshold: 85,
          defaultBlockDurationMin: 120,
        }),
      ],
    });

    const settings = await controller.get(admin);
    expect(settings.autoBlockEnabled).toBe(false);
    expect(settings.autoBlockThreshold).toBe(85);
    expect(settings.defaultBlockDurationMin).toBe(120);
    expect(settings.updatedAt).toBeInstanceOf(Date);
  });

  it("upserts partial settings atomically via INSERT ... ON CONFLICT DO UPDATE", async () => {
    const { controller, queries } = createSettingsHarness({
      upsertRow: makeSettingsTuple({
        autoBlockEnabled: false,
        autoBlockThreshold: 85,
        noiseFilterRules: { ignorePaths: ["/health", "/metrics"] },
        customFieldMappings: { src_ip: ["clientIp", "x_real_ip"] },
      }),
    });

    const updated = await controller.update(admin, {
      auto_block_enabled: false,
      auto_block_threshold: 85,
      noise_filter_rules: { ignorePaths: ["/health", "/metrics"] },
      custom_field_mappings: { src_ip: ["clientIp", "x_real_ip"] },
    });

    expect(updated.autoBlockEnabled).toBe(false);
    expect(updated.autoBlockThreshold).toBe(85);
    expect(updated.noiseFilterRules).toEqual({ ignorePaths: ["/health", "/metrics"] });
    expect(updated.customFieldMappings).toEqual({ src_ip: ["clientIp", "x_real_ip"] });

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toContain('insert into "organization_settings"');
    expect(queries[0]?.text).toContain('on conflict ("organization_id") do update set');
    expect(queries[0]?.text).toContain('"updated_at" = NOW()');
    expect(queries[0]?.text).not.toContain('"default_block_duration_min" =');
  });

  it("enforces owner/admin RBAC and strict payload validation", async () => {
    const { controller } = createSettingsHarness();

    for (const role of ["member", "analyst", "viewer"]) {
      await expect(
        controller.update({ ...admin, role }, { auto_block_enabled: false }),
      ).rejects.toBeInstanceOf(ForbiddenException);
    }

    await expect(controller.update(admin, {})).rejects.toBeInstanceOf(BadRequestException);
    await expect(controller.update(admin, { auto_block_threshold: 101 })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(
      controller.update(admin, { default_block_duration_min: 0 }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(controller.update(admin, { unknown_field: true })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(
      controller.update(admin, { custom_field_mappings: { not_a_column: ["foo"] } }),
    ).rejects.toBeInstanceOf(BadRequestException);
  });
});
