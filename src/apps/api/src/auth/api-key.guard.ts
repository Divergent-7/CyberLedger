import {
  type CanActivate,
  type ExecutionContext,
  Inject,
  Injectable,
  Logger,
  UnauthorizedException,
} from "@nestjs/common";
import { and, eq, isNull } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import { apiKeys } from "../database/schema.js";
import {
  type ApiKeyHash,
  type ApiKeyPrefix,
  hashApiKey,
  parseRawApiKey,
} from "./api-key.crypto.js";
import {
  API_KEY_CACHE_TTL_SEC,
  API_KEY_INVALID_TTL_SEC,
  type ApiKeyCache,
  attachApiKeyAuth,
  type AuthenticatedRequest,
  type CachedApiKeyEntry,
  extractSingleHeader,
} from "./auth.types.js";
import { RedisApiKeyCache } from "./redis-api-key.cache.js";

export interface ActiveApiKeyRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly keyPrefix: ApiKeyPrefix;
}

export interface ApiKeyLookup {
  findActiveByHash(keyHash: ApiKeyHash): Promise<ActiveApiKeyRecord | null>;
  touchLastUsedAt(keyId: string): Promise<void>;
}

@Injectable()
export class DrizzleApiKeyLookup implements ApiKeyLookup {
  constructor(private readonly database: DatabaseService) {}

  async findActiveByHash(keyHash: ApiKeyHash): Promise<ActiveApiKeyRecord | null> {
    const rows = await this.database.db
      .select({
        id: apiKeys.id,
        organizationId: apiKeys.organizationId,
        keyPrefix: apiKeys.keyPrefix,
      })
      .from(apiKeys)
      .where(and(eq(apiKeys.keyHash, keyHash), isNull(apiKeys.revokedAt)))
      .limit(1);

    const row = rows[0];
    if (!row) {
      return null;
    }

    return {
      id: row.id,
      organizationId: row.organizationId,
      keyPrefix: row.keyPrefix as ApiKeyPrefix,
    };
  }

  async touchLastUsedAt(keyId: string): Promise<void> {
    await this.database.db
      .update(apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiKeys.id, keyId));
  }
}

@Injectable()
export class ApiKeyGuard implements CanActivate {
  private readonly logger = new Logger(ApiKeyGuard.name);

  constructor(
    @Inject(RedisApiKeyCache) private readonly cache: ApiKeyCache,
    @Inject(DrizzleApiKeyLookup) private readonly lookup: ApiKeyLookup,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const rawHeader = extractSingleHeader(request.headers, "x-api-key");
    if (!rawHeader) {
      throw new UnauthorizedException("Missing API key");
    }

    const rawKey = parseRawApiKey(rawHeader);
    if (!rawKey) {
      throw new UnauthorizedException("Invalid API key");
    }

    const keyHash = hashApiKey(rawKey);
    const cached = await this.cache.get(keyHash);
    if (cached !== null) {
      if (cached.status === "invalid") {
        throw new UnauthorizedException("Invalid API key");
      }

      attachApiKeyAuth(request, {
        keyId: cached.keyId,
        organizationId: cached.organizationId,
        keyPrefix: cached.keyPrefix,
      });
      this.scheduleTouch(cached.keyId);
      return true;
    }

    const record = await this.lookup.findActiveByHash(keyHash);
    if (!record) {
      this.cacheInBackground(keyHash, { status: "invalid" }, API_KEY_INVALID_TTL_SEC);
      throw new UnauthorizedException("Invalid API key");
    }

    const activeEntry: CachedApiKeyEntry = {
      status: "active",
      keyId: record.id,
      organizationId: record.organizationId,
      keyPrefix: record.keyPrefix,
    };
    this.cacheInBackground(keyHash, activeEntry, API_KEY_CACHE_TTL_SEC);

    attachApiKeyAuth(request, {
      keyId: record.id,
      organizationId: record.organizationId,
      keyPrefix: record.keyPrefix,
    });
    this.scheduleTouch(record.id);
    return true;
  }

  private cacheInBackground(
    keyHash: ApiKeyHash,
    entry: CachedApiKeyEntry,
    ttlSeconds: number,
  ): void {
    void this.cache.set(keyHash, entry, ttlSeconds).catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.warn(`Failed to populate API key cache: ${message}`);
    });
  }

  private scheduleTouch(keyId: string): void {
    void this.touchLastUsedIfUnlocked(keyId).catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.warn(`Failed to update api_keys.last_used_at for ${keyId}: ${message}`);
    });
  }

  private async touchLastUsedIfUnlocked(keyId: string): Promise<void> {
    const acquired = await this.cache.acquireTouchLock(keyId);
    if (!acquired) {
      return;
    }
    await this.lookup.touchLastUsedAt(keyId);
  }
}
