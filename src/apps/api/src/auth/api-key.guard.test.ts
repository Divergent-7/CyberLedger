import { describe, expect, it } from "bun:test";

import { type ExecutionContext, UnauthorizedException } from "@nestjs/common";
import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool } from "pg";

import { ApiKeysService } from "../api-keys/api-keys.service.js";
import type { DatabaseService } from "../database/database.service.js";
import * as schema from "../database/schema.js";
import { type ApiKeyHash, generateApiKey } from "./api-key.crypto.js";
import { ApiKeyGuard } from "./api-key.guard.js";
import type { AuthenticatedRequest } from "./auth.types.js";
import {
  API_KEY_CACHE_TTL_SEC,
  API_KEY_INVALID_TTL_SEC,
  type CachedApiKeyEntry,
  type RedisApiKeyCache,
} from "./redis-api-key.cache.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const KEY_ID = "55555555-5555-4555-8555-555555555555";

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

  const fakePool = {
    query(queryConfig: { text: string }, values: unknown[] = []) {
      queries.push({ text: queryConfig.text, values });

      if (queryConfig.text.startsWith("select ")) {
        const keyHash = String(values[0]);
        const match = activeByHash.get(keyHash);
        if (!match) {
          return Promise.resolve({ rows: [], fields: [] });
        }
        return Promise.resolve({
          rows: [[match.id, match.organizationId, match.keyPrefix]],
          fields: [],
        });
      }

      if (queryConfig.text.startsWith("update ")) {
        touchedKeyIds.push(String(values[1]));
        resolveTouch?.();
        resolveTouch = null;
        return Promise.resolve({ rows: [], fields: [] });
      }

      return Promise.resolve({ rows: [], fields: [] });
    },
  } as unknown as Pool;

  const database = { db: drizzle(fakePool, { schema }) } as unknown as DatabaseService;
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
});
