import { describe, expect, it } from "bun:test";

import { BadRequestException, ForbiddenException, NotFoundException } from "@nestjs/common";

import { type ApiKeyHash, hashApiKey, parseRawApiKey } from "../auth/api-key.crypto.js";
import type { ApiKeyCache, CachedApiKeyEntry, VerifiedUserAuth } from "../auth/auth.types.js";
import { ApiKeysController } from "./api-keys.controller.js";
import type {
  ApiKeyMetadata,
  ApiKeysRepository,
  CreateApiKeyInsert,
  RevocableApiKeyRecord,
} from "./api-keys.repository.js";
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

class InMemoryApiKeysRepository implements ApiKeysRepository {
  private readonly rows = new Map<string, { metadata: ApiKeyMetadata; keyHash: ApiKeyHash }>();
  private counter = 0;

  insert(input: CreateApiKeyInsert): Promise<ApiKeyMetadata> {
    this.counter += 1;
    const id = `00000000-0000-4000-8000-${String(this.counter).padStart(12, "0")}`;
    const createdAt = new Date(Date.UTC(2026, 11, 2, 12, 0, this.counter));
    const metadata: ApiKeyMetadata = {
      id,
      organizationId: input.organizationId,
      name: input.name,
      keyPrefix: input.keyPrefix,
      lastUsedAt: null,
      revokedAt: null,
      createdBy: input.createdBy,
      createdAt,
    };

    this.rows.set(id, { metadata, keyHash: input.keyHash });
    return Promise.resolve(metadata);
  }

  listByOrganization(organizationId: string): Promise<ApiKeyMetadata[]> {
    const items = [...this.rows.values()]
      .filter((entry) => entry.metadata.organizationId === organizationId)
      .sort((a, b) => b.metadata.createdAt.getTime() - a.metadata.createdAt.getTime())
      .map((entry) => ({ ...entry.metadata }));
    return Promise.resolve(items);
  }

  findByIdForOrg(id: string, organizationId: string): Promise<RevocableApiKeyRecord | null> {
    const entry = this.rows.get(id);
    if (!entry || entry.metadata.organizationId !== organizationId) {
      return Promise.resolve(null);
    }
    return Promise.resolve({
      metadata: { ...entry.metadata },
      keyHash: entry.keyHash,
    });
  }

  markRevoked(id: string, organizationId: string, revokedAt: Date): Promise<ApiKeyMetadata | null> {
    const entry = this.rows.get(id);
    if (
      !entry ||
      entry.metadata.organizationId !== organizationId ||
      entry.metadata.revokedAt !== null
    ) {
      return Promise.resolve(null);
    }

    const updated: ApiKeyMetadata = { ...entry.metadata, revokedAt };
    this.rows.set(id, { metadata: updated, keyHash: entry.keyHash });
    return Promise.resolve(updated);
  }
}

class TrackingApiKeyCache implements ApiKeyCache {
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
  it("creates an API key for owner/admin, returns apiKey once, and never exposes keyHash", async () => {
    const repository = new InMemoryApiKeysRepository();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(repository, cache);
    const controller = new ApiKeysController(service);

    const created = await controller.create(OWNER_ORG_A, { name: "  prod-collector  " });

    expect(created.name).toBe("prod-collector");
    expect(created.organizationId).toBe(ORG_A);
    expect(created.createdBy).toBe(USER_ID);
    expect(created.apiKey).toMatch(/^cl_live_[0-9a-f]{64}$/);
    expect<string>(created.keyPrefix).toBe(created.apiKey.slice(0, 16));
    expect("keyHash" in created).toBe(false);

    const parsedRaw = parseRawApiKey(created.apiKey);
    expect(parsedRaw).not.toBeNull();
    if (!parsedRaw) {
      return;
    }

    const stored = await repository.findByIdForOrg(created.id, ORG_A);
    expect(stored?.keyHash).toBe(hashApiKey(parsedRaw));

    const adminCreated = await controller.create(ADMIN_ORG_A, { name: "staging-collector" });
    expect(adminCreated.name).toBe("staging-collector");
  });

  it("lists organization keys ordered by createdAt desc without keyHash or raw apiKey", async () => {
    const repository = new InMemoryApiKeysRepository();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(repository, cache);
    const controller = new ApiKeysController(service);

    const first = await controller.create(OWNER_ORG_A, { name: "first" });
    const second = await controller.create(OWNER_ORG_A, { name: "second" });
    await controller.create(OWNER_ORG_B, { name: "other-org" });

    const response = await controller.list(MEMBER_ORG_A);

    expect(response.keys.map((key) => key.id)).toEqual([second.id, first.id]);
    for (const key of response.keys) {
      expect(key.organizationId).toBe(ORG_A);
      expect("keyHash" in key).toBe(false);
      expect("apiKey" in key).toBe(false);
    }
  });

  it("revokes a key, evicts Redis cache, and makes repeated revocations idempotent", async () => {
    const repository = new InMemoryApiKeysRepository();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(repository, cache);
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

    const firstRevoke = await controller.revoke(OWNER_ORG_A, created.id);
    expect(firstRevoke.revokedAt).toBeInstanceOf(Date);
    expect("keyHash" in firstRevoke).toBe(false);
    expect(cache.entries.has(keyHash)).toBe(false);
    expect(cache.deletedHashes).toEqual([keyHash]);

    const secondRevoke = await controller.revoke(ADMIN_ORG_A, created.id);
    expect(secondRevoke.revokedAt?.toISOString()).toBe(firstRevoke.revokedAt?.toISOString());
    expect("keyHash" in secondRevoke).toBe(false);
    expect(cache.deletedHashes).toEqual([keyHash, keyHash]);
  });

  it("blocks member role from creating or revoking API keys with 403", async () => {
    const repository = new InMemoryApiKeysRepository();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(repository, cache);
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
    const repository = new InMemoryApiKeysRepository();
    const cache = new TrackingApiKeyCache();
    const service = new ApiKeysService(repository, cache);
    const controller = new ApiKeysController(service);

    const created = await controller.create(OWNER_ORG_A, { name: "org-a-key" });

    await expect(controller.revoke(OWNER_ORG_B, created.id)).rejects.toBeInstanceOf(
      NotFoundException,
    );

    expect(cache.deletedHashes).toEqual([]);
    const listOrgA = await controller.list(OWNER_ORG_A);
    expect(listOrgA.keys[0]?.revokedAt).toBeNull();
  });

  it("validates request payloads and path UUIDs at the controller boundary", () => {
    const repository = new InMemoryApiKeysRepository();
    const cache = new TrackingApiKeyCache();
    const controller = new ApiKeysController(new ApiKeysService(repository, cache));

    expect(() => controller.create(OWNER_ORG_A, { name: "   " })).toThrow(BadRequestException);
    expect(() => controller.create(OWNER_ORG_A, { name: "a".repeat(121) })).toThrow(
      BadRequestException,
    );
    expect(() => controller.create(OWNER_ORG_A, {})).toThrow(BadRequestException);
    expect(() => controller.revoke(OWNER_ORG_A, "not-a-uuid")).toThrow(BadRequestException);
  });
});
