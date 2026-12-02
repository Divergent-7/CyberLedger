import { describe, expect, it } from "bun:test";

import { type ExecutionContext, UnauthorizedException } from "@nestjs/common";

import { type ApiKeyHash, generateApiKey } from "./api-key.crypto.js";
import { type ActiveApiKeyRecord, ApiKeyGuard, type ApiKeyLookup } from "./api-key.guard.js";
import {
  API_KEY_CACHE_TTL_SEC,
  API_KEY_INVALID_TTL_SEC,
  type ApiKeyCache,
  type AuthenticatedRequest,
  type CachedApiKeyEntry,
  getAttachedApiKeyAuth,
} from "./auth.types.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const KEY_ID = "55555555-5555-4555-8555-555555555555";

function createHttpContext(request: AuthenticatedRequest): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => request,
    }),
  } as unknown as ExecutionContext;
}

class InMemoryApiKeyCache implements ApiKeyCache {
  readonly entries = new Map<ApiKeyHash, { entry: CachedApiKeyEntry; ttlSeconds: number }>();
  readonly touchLocks = new Set<string>();
  getCalls = 0;

  get(keyHash: ApiKeyHash): Promise<CachedApiKeyEntry | null> {
    this.getCalls += 1;
    return Promise.resolve(this.entries.get(keyHash)?.entry ?? null);
  }

  set(keyHash: ApiKeyHash, entry: CachedApiKeyEntry, ttlSeconds: number): Promise<void> {
    this.entries.set(keyHash, { entry, ttlSeconds });
    return Promise.resolve();
  }

  del(keyHash: ApiKeyHash): Promise<void> {
    this.entries.delete(keyHash);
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

class InMemoryApiKeyLookup implements ApiKeyLookup {
  readonly records = new Map<ApiKeyHash, ActiveApiKeyRecord>();
  findCalls = 0;
  touchedKeyIds: string[] = [];

  findActiveByHash(keyHash: ApiKeyHash): Promise<ActiveApiKeyRecord | null> {
    this.findCalls += 1;
    return Promise.resolve(this.records.get(keyHash) ?? null);
  }

  touchLastUsedAt(keyId: string): Promise<void> {
    this.touchedKeyIds.push(keyId);
    return Promise.resolve();
  }
}

describe("ApiKeyGuard", () => {
  it("rejects missing or malformed x-api-key without querying cache or database", async () => {
    const cache = new InMemoryApiKeyCache();
    const lookup = new InMemoryApiKeyLookup();
    const guard = new ApiKeyGuard(cache, lookup);

    await expect(guard.canActivate(createHttpContext({ headers: {} }))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    await expect(
      guard.canActivate(createHttpContext({ headers: { "x-api-key": "not-a-valid-key" } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);

    expect(cache.getCalls).toBe(0);
    expect(lookup.findCalls).toBe(0);
  });

  it("verifies active key on cache miss, caches active entry, and throttles lastUsedAt updates", async () => {
    const generated = generateApiKey();
    const cache = new InMemoryApiKeyCache();
    const lookup = new InMemoryApiKeyLookup();
    lookup.records.set(generated.keyHash, {
      id: KEY_ID,
      organizationId: ORG_ID,
      keyPrefix: generated.keyPrefix,
    });
    const guard = new ApiKeyGuard(cache, lookup);

    const firstRequest: AuthenticatedRequest = {
      headers: { "x-api-key": generated.rawKey },
    };
    const firstAllowed = await guard.canActivate(createHttpContext(firstRequest));
    await Bun.sleep(10);

    expect(firstAllowed).toBe(true);
    expect(getAttachedApiKeyAuth(firstRequest)).toEqual({
      keyId: KEY_ID,
      organizationId: ORG_ID,
      keyPrefix: generated.keyPrefix,
    });
    expect(lookup.findCalls).toBe(1);
    expect(cache.entries.get(generated.keyHash)).toEqual({
      entry: {
        status: "active",
        keyId: KEY_ID,
        organizationId: ORG_ID,
        keyPrefix: generated.keyPrefix,
      },
      ttlSeconds: API_KEY_CACHE_TTL_SEC,
    });
    expect(lookup.touchedKeyIds).toEqual([KEY_ID]);

    const secondRequest: AuthenticatedRequest = {
      headers: { "x-api-key": generated.rawKey },
    };
    const secondAllowed = await guard.canActivate(createHttpContext(secondRequest));
    await Bun.sleep(10);

    expect(secondAllowed).toBe(true);
    expect(getAttachedApiKeyAuth(secondRequest)).toEqual({
      keyId: KEY_ID,
      organizationId: ORG_ID,
      keyPrefix: generated.keyPrefix,
    });
    expect(lookup.findCalls).toBe(1);
    expect(lookup.touchedKeyIds).toEqual([KEY_ID]);
  });

  it("negative-caches unknown or revoked keys and rejects subsequent cached hits without DB lookup", async () => {
    const generated = generateApiKey();
    const cache = new InMemoryApiKeyCache();
    const lookup = new InMemoryApiKeyLookup();
    const guard = new ApiKeyGuard(cache, lookup);

    await expect(
      guard.canActivate(createHttpContext({ headers: { "x-api-key": generated.rawKey } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);

    expect(lookup.findCalls).toBe(1);
    expect(cache.entries.get(generated.keyHash)).toEqual({
      entry: { status: "invalid" },
      ttlSeconds: API_KEY_INVALID_TTL_SEC,
    });

    await expect(
      guard.canActivate(createHttpContext({ headers: { "x-api-key": generated.rawKey } })),
    ).rejects.toBeInstanceOf(UnauthorizedException);

    expect(lookup.findCalls).toBe(1);
  });
});
