import { ForbiddenException, Injectable, NotFoundException } from "@nestjs/common";
import { and, desc, eq, isNull, sql } from "drizzle-orm";

import {
  type ApiKeyHash,
  type ApiKeyPrefix,
  generateApiKey,
  type RawApiKey,
} from "../auth/api-key.crypto.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { RedisApiKeyCache } from "../auth/redis-api-key.cache.js";
import { DatabaseService } from "../database/database.service.js";
import { type ApiKeyRow, apiKeys } from "../database/schema.js";

export type ApiKeyMetadata = Omit<ApiKeyRow, "keyHash" | "keyPrefix"> & {
  readonly keyPrefix: ApiKeyPrefix;
};

export interface CreatedApiKeyResponse {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly keyPrefix: ApiKeyPrefix;
  readonly apiKey: RawApiKey;
  readonly createdBy: string | null;
  readonly createdAt: Date;
}

export interface ActiveApiKeyRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly keyPrefix: ApiKeyPrefix;
}

const API_KEY_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

const SAFE_API_KEY_COLUMNS = {
  id: apiKeys.id,
  organizationId: apiKeys.organizationId,
  name: apiKeys.name,
  keyPrefix: apiKeys.keyPrefix,
  lastUsedAt: apiKeys.lastUsedAt,
  revokedAt: apiKeys.revokedAt,
  createdBy: apiKeys.createdBy,
  createdAt: apiKeys.createdAt,
};

function assertCanManageApiKeys(auth: VerifiedUserAuth): void {
  if (!API_KEY_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException("Only organization owners and admins can manage API keys");
  }
}

@Injectable()
export class ApiKeysService {
  constructor(
    private readonly database: DatabaseService,
    private readonly cache: RedisApiKeyCache,
  ) {}

  async create(auth: VerifiedUserAuth, name: string): Promise<CreatedApiKeyResponse> {
    assertCanManageApiKeys(auth);

    const generated = generateApiKey();
    const [inserted] = await this.database.db
      .insert(apiKeys)
      .values({
        organizationId: auth.organizationId,
        name,
        keyPrefix: generated.keyPrefix,
        keyHash: generated.keyHash,
        createdBy: auth.userId,
      })
      .returning(SAFE_API_KEY_COLUMNS);

    if (!inserted) {
      throw new Error("Failed to insert API key");
    }

    return {
      id: inserted.id,
      organizationId: inserted.organizationId,
      name: inserted.name,
      keyPrefix: inserted.keyPrefix as ApiKeyPrefix,
      apiKey: generated.rawKey,
      createdBy: inserted.createdBy,
      createdAt: inserted.createdAt,
    };
  }

  async list(organizationId: string): Promise<ApiKeyMetadata[]> {
    const rows = await this.database.db
      .select(SAFE_API_KEY_COLUMNS)
      .from(apiKeys)
      .where(eq(apiKeys.organizationId, organizationId))
      .orderBy(desc(apiKeys.createdAt));

    return rows.map((row) => ({ ...row, keyPrefix: row.keyPrefix as ApiKeyPrefix }));
  }

  async revoke(auth: VerifiedUserAuth, id: string): Promise<ApiKeyMetadata> {
    assertCanManageApiKeys(auth);

    const [row] = await this.database.db
      .update(apiKeys)
      .set({ revokedAt: sql`COALESCE(${apiKeys.revokedAt}, NOW())` })
      .where(and(eq(apiKeys.id, id), eq(apiKeys.organizationId, auth.organizationId)))
      .returning({
        ...SAFE_API_KEY_COLUMNS,
        keyHash: apiKeys.keyHash,
      });

    if (!row) {
      throw new NotFoundException("API key not found");
    }

    const { keyHash, ...metadata } = row;
    await this.cache.markRevoked(keyHash as ApiKeyHash);
    return { ...metadata, keyPrefix: metadata.keyPrefix as ApiKeyPrefix };
  }

  async findActiveByHash(keyHash: ApiKeyHash): Promise<ActiveApiKeyRecord | null> {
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
      return null;
    }

    return {
      id: record.id,
      organizationId: record.organizationId,
      keyPrefix: record.keyPrefix as ApiKeyPrefix,
    };
  }

  async touchLastUsed(keyId: string): Promise<void> {
    await this.database.db
      .update(apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiKeys.id, keyId));
  }
}
