import { describe, expect, it } from "bun:test";

import { BadRequestException, ForbiddenException, NotFoundException } from "@nestjs/common";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import { type ApiKeyHash, hashApiKey, parseRawApiKey } from "../auth/api-key.crypto.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { CachedApiKeyEntry, RedisApiKeyCache } from "../auth/redis-api-key.cache.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { ApiKeysController } from "./api-keys.controller.js";
import { ApiKeysService } from "./api-keys.service.js";

const ORG_A = "22222222-2222-4222-8222-222222222222";
const ORG_B = "33333333-3333-4333-8333-333333333333";
const USER_ID = "11111111-1111-4111-8111-111111111111";

const OWNER_ORG_A: VerifiedUserAuth = {
  userId: USER_ID,
  email: "owner@example.com",
  organizationId: ORG_A,
  role: "owner",
};

const ADMIN_ORG_A: VerifiedUserAuth = {
  userId: USER_ID,
  email: "admin@example.com",
  organizationId: ORG_A,
  role: "admin",
};

const MEMBER_ORG_A: VerifiedUserAuth = {
  userId: USER_ID,
  email: "member@example.com",
  organizationId: ORG_A,
  role: "member",
};

const OWNER_ORG_B: VerifiedUserAuth = {
  userId: USER_ID,
  email: "owner-b@example.com",
  organizationId: ORG_B,
  role: "owner",
};

interface StoredRow {
  id: string;
  organizationId: string;
  name: string;
  keyPrefix: string;
  keyHash: string;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  createdBy: string | null;
  createdAt: Date;
}

interface RecordedQuery {
  text: string;
  values: unknown[];
}

function createDrizzleHarness() {
  const rows = new Map<string, StoredRow>();
  const queries: RecordedQuery[] = [];
  let counter = 0;

  const toSafeTuple = (row: StoredRow) => [
    row.id,
    row.organizationId,
    row.name,
    row.keyPrefix,
    row.lastUsedAt,
    row.revokedAt,
    row.createdBy,
    row.createdAt,
  ];

  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });

      if (queryConfig.text.startsWith("insert into ")) {
        counter += 1;
        const id = `00000000-0000-4000-8000-${String(counter).padStart(12, "0")}`;
        const row: StoredRow = {
          id,
          organizationId: String(values[0]),
          name: String(values[1]),
          keyPrefix: String(values[2]),
          keyHash: String(values[3]),
          lastUsedAt: null,
          revokedAt: null,
          createdBy: typeof values[4] === "string" ? values[4] : null,
          createdAt: new Date(Date.UTC(2026, 11, 2, 12, 0, counter)),
        };
        rows.set(id, row);
        return Promise.resolve({ rows: [toSafeTuple(row)], fields: [] });
      }

      if (queryConfig.text.startsWith("select ")) {
        const orgId = String(values[0]);
        const matched = [...rows.values()]
          .filter((row) => row.organizationId === orgId)
          .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
          .map(toSafeTuple);
        return Promise.resolve({ rows: matched, fields: [] });
      }

      if (queryConfig.text.startsWith("update ")) {
        const id = String(values[0]);
        const orgId = String(values[1]);
        const existing = rows.get(id);
        if (!existing || existing.organizationId !== orgId) {
          return Promise.resolve({ rows: [], fields: [] });
        }
        const updated: StoredRow = {
          ...existing,
          revokedAt: existing.revokedAt ?? new Date(Date.UTC(2026, 11, 2, 13, 0, 0)),
        };
        rows.set(id, updated);
        return Promise.resolve({
          rows: [[...toSafeTuple(updated), updated.keyHash]],
          fields: [],
        });
      }

      return Promise.resolve({ rows: [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
  return { database, rows, queries };
}

class TrackingApiKeyCache {
  readonly deletedHashes: ApiKeyHash[] = [];
  readonly entries = new Map<ApiKeyHash, CachedApiKeyEntry>();

  get(keyHash: ApiKeyHash): Promise<CachedApiKeyEntry | null> {
    return Promise.resolve(this.entries.get(keyHash) ?? null);
  }

  set(keyHash: ApiKeyHash, entry: CachedApiKeyEntry): Promise<void> {
    this.entries.set(keyHash, entry);
    return Promise.resolve();
  }

  del(keyHash: ApiKeyHash): Promise<void> {
    this.deletedHashes.push(keyHash);
    this.entries.delete(keyHash);
    return Promise.resolve();
  }

  acquireTouchLock(): Promise<boolean> {
    return Promise.resolve(true);
  }
}

describe("ApiKeysService & ApiKeysController", () => {
  it("creates an API key for owner/admin, stores SHA-256 hash, and omits key_hash from RETURNING", async () => {
    const { database, rows, queries } = createDrizzleHarness();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const controller = new ApiKeysController(service);

    const created = await controller.create(OWNER_ORG_A, { name: "  prod-collector  " });

    expect(created.name).toBe("prod-collector");
    expect(created.organizationId).toBe(ORG_A);
    expect(created.createdBy).toBe(USER_ID);
    expect(created.apiKey).toMatch(/^cl_live_[0-9a-f]{64}$/);
    expect<string>(created.keyPrefix).toBe(created.apiKey.slice(0, 16));
    expect("keyHash" in created).toBe(false);
    expect(queries[0]?.text).not.toContain(
      'returning "id", "organization_id", "name", "key_prefix", "key_hash"',
    );
    expect(queries[0]?.text.split("returning")[1]).not.toContain("key_hash");

    const parsedRaw = parseRawApiKey(created.apiKey);
    expect(parsedRaw).not.toBeNull();
    if (!parsedRaw) {
      return;
    }

    expect(rows.get(created.id)?.keyHash).toBe(hashApiKey(parsedRaw));

    const adminCreated = await controller.create(ADMIN_ORG_A, { name: "staging-collector" });
    expect(adminCreated.name).toBe("staging-collector");
  });

  it("lists organization keys with org WHERE filter, created_at DESC ordering, and no key_hash column", async () => {
    const { database, queries } = createDrizzleHarness();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const controller = new ApiKeysController(service);

    const first = await controller.create(OWNER_ORG_A, { name: "first" });
    const second = await controller.create(OWNER_ORG_A, { name: "second" });
    await controller.create(OWNER_ORG_B, { name: "other-org" });

    const response = await controller.list(MEMBER_ORG_A);
    const listQuery = queries.find((q) => q.text.startsWith("select "));

    expect(listQuery?.text).toContain('"api_keys"."organization_id" = $1');
    expect(listQuery?.text).toContain('order by "api_keys"."created_at" desc');
    expect(listQuery?.text).not.toContain("key_hash");
    expect(listQuery?.values).toEqual([ORG_A]);

    expect(response.keys.map((key) => key.id)).toEqual([second.id, first.id]);
    for (const key of response.keys) {
      expect(key.organizationId).toBe(ORG_A);
      expect("keyHash" in key).toBe(false);
      expect("apiKey" in key).toBe(false);
    }
  });

  it("revokes a key atomically in one COALESCE query, evicts cache, and stays idempotent", async () => {
    const { database, queries } = createDrizzleHarness();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const controller = new ApiKeysController(service);

    const created = await controller.create(OWNER_ORG_A, { name: "edge-agent" });
    const parsedRaw = parseRawApiKey(created.apiKey);
    expect(parsedRaw).not.toBeNull();
    if (!parsedRaw) {
      return;
    }
    const keyHash = hashApiKey(parsedRaw);

    await cache.set(keyHash, {
      status: "active",
      keyId: created.id,
      organizationId: ORG_A,
      keyPrefix: created.keyPrefix,
    });

    const beforeCount = queries.length;
    const firstRevoke = await controller.revoke(OWNER_ORG_A, created.id);
    const revokeQueries = queries.slice(beforeCount);

    expect(revokeQueries).toHaveLength(1);
    expect(revokeQueries[0]?.text).toContain('COALESCE("api_keys"."revoked_at", NOW())');
    expect(revokeQueries[0]?.text).toContain('"api_keys"."organization_id" = $2');
    expect(firstRevoke.revokedAt).toBeInstanceOf(Date);
    expect("keyHash" in firstRevoke).toBe(false);
    expect(cache.entries.has(keyHash)).toBe(false);
    expect(cache.deletedHashes).toEqual([keyHash]);

    const secondRevoke = await controller.revoke(ADMIN_ORG_A, created.id);
    expect(secondRevoke.revokedAt?.toISOString()).toBe(firstRevoke.revokedAt?.toISOString());
    expect("keyHash" in secondRevoke).toBe(false);
  });

  it("blocks member role from creating or revoking API keys with 403", async () => {
    const { database } = createDrizzleHarness();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const controller = new ApiKeysController(service);

    const created = await controller.create(OWNER_ORG_A, { name: "owner-key" });

    await expect(
      controller.create(MEMBER_ORG_A, { name: "member-attempt" }),
    ).rejects.toBeInstanceOf(ForbiddenException);

    await expect(controller.revoke(MEMBER_ORG_A, created.id)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it("returns 404 when attempting cross-organization revocation", async () => {
    const { database } = createDrizzleHarness();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const controller = new ApiKeysController(service);

    const created = await controller.create(OWNER_ORG_A, { name: "org-a-key" });

    await expect(controller.revoke(OWNER_ORG_B, created.id)).rejects.toBeInstanceOf(
      NotFoundException,
    );

    expect(cache.deletedHashes).toEqual([]);
    const listOrgA = await controller.list(OWNER_ORG_A);
    expect(listOrgA.keys[0]?.revokedAt).toBeNull();
  });

  it("validates request payloads and path UUIDs at the controller boundary", async () => {
    const { database } = createDrizzleHarness();
    const cache = new TrackingApiKeyCache();
    const controller = new ApiKeysController(
      new ApiKeysService(database, cache as unknown as RedisApiKeyCache),
    );

    await expect(controller.create(OWNER_ORG_A, { name: "   " })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(controller.create(OWNER_ORG_A, { name: "a".repeat(121) })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(controller.create(OWNER_ORG_A, {})).rejects.toBeInstanceOf(BadRequestException);
    await expect(controller.revoke(OWNER_ORG_A, "not-a-uuid")).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });
});
