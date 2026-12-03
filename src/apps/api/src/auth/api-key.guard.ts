import {
  type CanActivate,
  type ExecutionContext,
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
  type AuthenticatedRequest,
  extractSingleHeader,
  type VerifiedApiKeyAuth,
} from "./auth.types.js";
import {
  API_KEY_CACHE_TTL_SEC,
  API_KEY_INVALID_TTL_SEC,
  type CachedApiKeyEntry,
  RedisApiKeyCache,
} from "./redis-api-key.cache.js";

@Injectable()
export class ApiKeyGuard implements CanActivate {
  private readonly logger = new Logger(ApiKeyGuard.name);

  constructor(
    private readonly cache: RedisApiKeyCache,
    private readonly database: DatabaseService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const rawHeader = extractSingleHeader(request.headers, "x-api-key");
    if (!rawHeader) {
      throw new UnauthorizedException("Missing API key");
    }

    request.cyberledgerApiKey = await this.verifyRawKey(rawHeader);
    return true;
  }

  async verifyRawKey(rawHeader: string): Promise<VerifiedApiKeyAuth> {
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

      this.scheduleTouch(cached.keyId);
      return {
        keyId: cached.keyId,
        organizationId: cached.organizationId,
        keyPrefix: cached.keyPrefix,
      };
    }

    const [record] = await this.database.db
      .select({
        id: apiKeys.id,
        organizationId: apiKeys.organizationId,
        keyPrefix: apiKeys.keyPrefix,
      })
      .from(apiKeys)
      .where(and(eq(apiKeys.keyHash, keyHash), isNull(apiKeys.revokedAt)))
      .limit(1);

    if (!record) {
      this.cacheInBackground(keyHash, { status: "invalid" }, API_KEY_INVALID_TTL_SEC);
      throw new UnauthorizedException("Invalid API key");
    }

    const keyPrefix = record.keyPrefix as ApiKeyPrefix;
    const activeEntry: CachedApiKeyEntry = {
      status: "active",
      keyId: record.id,
      organizationId: record.organizationId,
      keyPrefix,
    };
    this.cacheInBackground(keyHash, activeEntry, API_KEY_CACHE_TTL_SEC);

    this.scheduleTouch(record.id);
    return {
      keyId: record.id,
      organizationId: record.organizationId,
      keyPrefix,
    };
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
    await this.database.db
      .update(apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiKeys.id, keyId));
  }
}
