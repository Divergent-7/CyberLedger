import { describe, expect, it } from "bun:test";

import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  NotFoundException,
} from "@nestjs/common";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { AllowlistsController } from "./allowlists.controller.js";
import { AllowlistsService, normalizeCidrInput } from "./allowlists.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "33333333-3333-4333-8333-333333333333";
const ALLOWLIST_ID = "019a4f30-7c1b-7000-8000-000000000301";

interface RecordedQuery {
  readonly text: string;
  readonly values: unknown[];
}

function makeAllowlistTuple(overrides: Partial<schema.AllowlistRow> = {}): unknown[] {
  const row: schema.AllowlistRow = {
    id: ALLOWLIST_ID,
    organizationId: ORG_ID,
    cidr: "10.0.0.0/8",
    label: "Corporate VPN",
    createdBy: USER_ID,
    createdAt: new Date("2026-12-03T18:10:00.000Z"),
    ...overrides,
  };
  return [row.id, row.organizationId, row.cidr, row.label, row.createdBy, row.createdAt];
}

function createAllowlistsHarness(
  options: {
    rows?: unknown[][];
    insertError?: Error;
  } = {},
) {
  const queries: RecordedQuery[] = [];
  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });
      if (queryConfig.text.startsWith('insert into "allowlists"') && options.insertError) {
        return Promise.reject(options.insertError);
      }
      return Promise.resolve({ rows: options.rows ?? [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  const service = new AllowlistsService(database);
  const controller = new AllowlistsController(service);
  return { service, controller, queries };
}

describe("normalizeCidrInput", () => {
  it("normalizes bare IPv4/IPv6 addresses, canonicalizes network host bits, and validates CIDR prefix bounds", () => {
    expect(normalizeCidrInput("203.0.113.10")).toBe("203.0.113.10/32");
    expect(normalizeCidrInput("2001:db8::1")).toBe("2001:db8::1/128");
    expect(normalizeCidrInput("10.0.0.0/8")).toBe("10.0.0.0/8");
    expect(normalizeCidrInput("10.0.0.5/8")).toBe("10.0.0.0/8");
    expect(normalizeCidrInput("2001:0db8::1/32")).toBe("2001:db8::/32");
    expect(normalizeCidrInput("2001:db8::/32")).toBe("2001:db8::/32");
    expect(normalizeCidrInput("10.0.0.0/33")).toBeNull();
    expect(normalizeCidrInput("not-an-ip/24")).toBeNull();
    expect(normalizeCidrInput("10.0.0.1/24/16")).toBeNull();
  });
});

describe("AllowlistsService & AllowlistsController", () => {
  const admin: VerifiedUserAuth = {
    userId: USER_ID,
    email: "admin@cyberledger.dev",
    organizationId: ORG_ID,
    role: "admin",
  };

  it("creates allowlist entries for owner/admin and normalizes bare IPs to /32", async () => {
    const { controller, queries } = createAllowlistsHarness({
      rows: [makeAllowlistTuple({ cidr: "203.0.113.10/32", label: "Office Static IP" })],
    });

    const created = await controller.create(admin, {
      cidr: "203.0.113.10",
      label: "Office Static IP",
    });

    expect(created.cidr).toBe("203.0.113.10/32");
    expect(queries[0]?.text).toContain('insert into "allowlists"');
    expect(queries[0]?.values).toEqual([ORG_ID, "203.0.113.10/32", "Office Static IP", USER_ID]);
  });

  it("throws 409 Conflict on duplicate organization CIDR, 403 for non-admins, and 400 for invalid inputs", async () => {
    const duplicateError = Object.assign(new Error("duplicate"), { code: "23505" });
    const dup = createAllowlistsHarness({ insertError: duplicateError });
    await expect(
      dup.controller.create(admin, { cidr: "10.0.0.0/8", label: "VPN" }),
    ).rejects.toBeInstanceOf(ConflictException);

    const member: VerifiedUserAuth = { ...admin, role: "member" };
    const { controller } = createAllowlistsHarness();
    await expect(
      controller.create(member, { cidr: "10.0.0.0/8", label: "VPN" }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    await expect(controller.remove(member, ALLOWLIST_ID)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(
      controller.create(admin, { cidr: "999.999.999.999", label: "Bad" }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(controller.remove(admin, "not-a-uuid")).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });

  it("checks CIDR containment with native PostgreSQL inet <<= cidr operator and handles delete 404", async () => {
    const { service, queries } = createAllowlistsHarness({
      rows: [makeAllowlistTuple()],
    });

    const match = await service.findMatchingAllowlist(ORG_ID, "10.24.0.5");
    expect(match?.cidr).toBe("10.0.0.0/8");
    expect(queries[0]?.text).toContain('::inet <<= "allowlists"."cidr"');
    expect(queries[0]?.values).toEqual([ORG_ID, "10.24.0.5", 1]);

    const missing = createAllowlistsHarness({ rows: [] });
    await expect(missing.service.remove(admin, ALLOWLIST_ID)).rejects.toBeInstanceOf(
      NotFoundException,
    );
  });
});
