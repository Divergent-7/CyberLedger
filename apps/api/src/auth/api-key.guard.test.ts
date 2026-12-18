import { describe, expect, it } from "bun:test";

import { type ExecutionContext, UnauthorizedException } from "@nestjs/common";

import { ApiKeysService } from "../api-keys/api-keys.service.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import type { RedisService } from "../redis/redis.service.js";
import { type ApiKeyHash, generateApiKey } from "./api-key.crypto.js";
import { ApiKeyGuard } from "./api-key.guard.js";
import type { AuthenticatedRequest, VerifiedUserAuth } from "./auth.types.js";
import {
  API_KEY_CACHE_TTL_SEC,
  API_KEY_INVALID_TTL_SEC,
  type CachedApiKeyEntry,
  RedisApiKeyCache,
} from "./redis-api-key.cache.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const KEY_ID = "55555555-5555-4555-8555-555555555555";

const OWNER_AUTH: VerifiedUserAuth = {
  userId: "11111111-1111-4111-8111-111111111111",
  email: "owner@example.com",
  organizationId: ORG_ID,
  role: "owner",
};

function createHttpContext(request: AuthenticatedRequest): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => request,
    }),
  } as unknown as ExecutionContext;
}

class InMemoryApiKeyCache {
  readonly entries = new Map<ApiKeyHash, { entry: CachedApiKeyEntry; ttlSeconds: number }>();
  readonly touchLocks = new Set<string>();
  getCalls = 0;

  get(keyHash: ApiKeyHash): Promise<CachedApiKeyEntry | null> {
    this.getCalls += 1;
    return Promise.resolve(this.entries.get(keyHash)?.entry ?? null);
  }

  setIfAbsent(keyHash: ApiKeyHash, entry: CachedApiKeyEntry, ttlSeconds: number): Promise<void> {
    if (!this.entries.has(keyHash)) {
      this.entries.set(keyHash, { entry, ttlSeconds });
    }
    return Promise.resolve();
  }

  markRevoked(keyHash: ApiKeyHash): Promise<void> {
    this.entries.set(keyHash, { entry: { status: "invalid" }, ttlSeconds: API_KEY_CACHE_TTL_SEC });
    return Promise.resolve();
  }

  acquireTouchLock(keyId: string): Promise<boolean> {
    if (this.touchLocks.has(keyId)) {
      return Promise.resolve(false);
    }
    this.touchLocks.add(keyId);
    return Promise.resolve(true);
  }
}

interface RecordedQuery {
  text: string;
  values: unknown[];
}

function createFakeDatabase(
  activeByHash: Map<string, { id: string; organizationId: string; keyPrefix: string }>,
) {
  const queries: RecordedQuery[] = [];
  const touchedKeyIds: string[] = [];
  let resolveTouch: (() => void) | null = null;

  const waitForNextTouch = () =>
    new Promise<void>((resolve) => {
      resolveTouch = resolve;
    });

  const database = createTestDatabaseService((text, values) => {
    queries.push({ text, values });

    if (text.startsWith("select ")) {
      const keyHash = String(values[0]);
      const match = activeByHash.get(keyHash);
      if (!match) {
        return [];
      }
      return [[match.id, match.organizationId, match.keyPrefix]];
    }

    if (text.startsWith("update ")) {
      touchedKeyIds.push(String(values[1]));
      resolveTouch?.();
      resolveTouch = null;
      return [];
    }

    return [];
  });
  return { database, queries, touchedKeyIds, waitForNextTouch };
}

describe("ApiKeyGuard", () => {
  it("rejects missing or malformed x-api-key without querying cache or database", async () => {
    const cache = new InMemoryApiKeyCache();
    const { database, queries } = createFakeDatabase(new Map());
    const apiKeysService = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const guard = new ApiKeyGuard(cache as unknown as RedisApiKeyCache, apiKeysService);

    await expect(guard.canActivate(createHttpContext({ headers: {} }))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    await expect(
      guard.canActivate(createHttpContext({ headers: { "x-api-key": "not-a-valid-key" } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);

    expect(cache.getCalls).toBe(0);
    expect(queries).toHaveLength(0);
  });

  it("verifies active key via SQL with revoked_at IS NULL, caches entry, and throttles lastUsedAt", async () => {
    const generated = generateApiKey();
    const cache = new InMemoryApiKeyCache();
    const { database, queries, touchedKeyIds, waitForNextTouch } = createFakeDatabase(
      new Map([
        [generated.keyHash, { id: KEY_ID, organizationId: ORG_ID, keyPrefix: generated.keyPrefix }],
      ]),
    );
    const apiKeysService = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const guard = new ApiKeyGuard(cache as unknown as RedisApiKeyCache, apiKeysService);

    const touchDone = waitForNextTouch();
    const firstRequest: AuthenticatedRequest = {
      headers: { "x-api-key": generated.rawKey },
    };
    const firstAllowed = await guard.canActivate(createHttpContext(firstRequest));
    await touchDone;

    expect(firstAllowed).toBe(true);
    expect(firstRequest.cyberledgerApiKey).toEqual({
      keyId: KEY_ID,
      organizationId: ORG_ID,
      keyPrefix: generated.keyPrefix,
    });
    expect(queries[0]?.text).toContain('"api_keys"."revoked_at" is null');
    expect(cache.entries.get(generated.keyHash)).toEqual({
      entry: {
        status: "active",
        keyId: KEY_ID,
        organizationId: ORG_ID,
        keyPrefix: generated.keyPrefix,
      },
      ttlSeconds: API_KEY_CACHE_TTL_SEC,
    });
    expect(touchedKeyIds).toEqual([KEY_ID]);

    const secondRequest: AuthenticatedRequest = {
      headers: { "x-api-key": generated.rawKey },
    };
    const secondAllowed = await guard.canActivate(createHttpContext(secondRequest));
    await Promise.resolve();

    expect(secondAllowed).toBe(true);
    expect(secondRequest.cyberledgerApiKey).toEqual({
      keyId: KEY_ID,
      organizationId: ORG_ID,
      keyPrefix: generated.keyPrefix,
    });
    expect(queries.filter((q) => q.text.startsWith("select "))).toHaveLength(1);
    expect(touchedKeyIds).toEqual([KEY_ID]);
  });

  it("negative-caches unknown or revoked keys and rejects subsequent cached hits without DB lookup", async () => {
    const generated = generateApiKey();
    const cache = new InMemoryApiKeyCache();
    const { database, queries } = createFakeDatabase(new Map());
    const apiKeysService = new ApiKeysService(database, cache as unknown as RedisApiKeyCache);
    const guard = new ApiKeyGuard(cache as unknown as RedisApiKeyCache, apiKeysService);

    await expect(
      guard.canActivate(createHttpContext({ headers: { "x-api-key": generated.rawKey } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);

    expect(queries).toHaveLength(1);
    expect(cache.entries.get(generated.keyHash)).toEqual({
      entry: { status: "invalid" },
      ttlSeconds: API_KEY_INVALID_TTL_SEC,
    });

    await expect(
      guard.canActivate(createHttpContext({ headers: { "x-api-key": generated.rawKey } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);

    expect(queries).toHaveLength(1);
  });

  it("keeps rejecting a key revoked while a cold-cache lookup was in flight", async () => {
    const generated = generateApiKey();
    const store = new Map<string, string>();
    // Same semantics as RedisService: values are JSON strings, NX writes skip existing keys.
    const redis = {
      getJson: (key: string) => {
        const raw = store.get(key);
        return Promise.resolve(raw === undefined ? null : (JSON.parse(raw) as unknown));
      },
      setJson: (key: string, value: unknown) => {
        store.set(key, JSON.stringify(value));
        return Promise.resolve();
      },
      setNxEx: (key: string, value: string) => {
        if (store.has(key)) {
          return Promise.resolve(false);
        }
        store.set(key, value);
        return Promise.resolve(true);
      },
      del: (key: string) => {
        store.delete(key);
        return Promise.resolve();
      },
    } as unknown as RedisService;
    const cache = new RedisApiKeyCache(redis);

    let revoked = false;
    let releaseLookup = () => {};
    const lookupGate = new Promise<void>((resolve) => {
      releaseLookup = resolve;
    });
    let lookupStarted = () => {};
    const lookupIssued = new Promise<void>((resolve) => {
      lookupStarted = resolve;
    });
    let heldLookup = true;
    const database = createTestDatabaseService(async (text) => {
      if (text.startsWith("select ")) {
        // Read the row now, answer later: the revoke commits in between.
        const rows = revoked ? [] : [[KEY_ID, ORG_ID, generated.keyPrefix]];
        if (heldLookup) {
          heldLookup = false;
          lookupStarted();
          await lookupGate;
        }
        return rows;
      }
      if (text.includes("COALESCE")) {
        revoked = true;
        const revokedAt = new Date();
        return [
          [
            KEY_ID,
            ORG_ID,
            "edge",
            generated.keyPrefix,
            null,
            revokedAt,
            null,
            revokedAt,
            generated.keyHash,
          ],
        ];
      }
      return [];
    });
    const apiKeysService = new ApiKeysService(database, cache);
    const guard = new ApiKeyGuard(cache, apiKeysService);

    const inFlight = guard.verifyRawKey(generated.rawKey);
    await lookupIssued;
    await apiKeysService.revoke(OWNER_AUTH, KEY_ID);
    releaseLookup();
    // The in-flight request was authorized before the revoke committed.
    expect((await inFlight).keyId).toBe(KEY_ID);

    await expect(guard.verifyRawKey(generated.rawKey)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });
});
