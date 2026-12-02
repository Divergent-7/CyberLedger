import { Injectable } from "@nestjs/common";
import { and, desc, eq, isNull } from "drizzle-orm";

import type { ApiKeyHash, ApiKeyPrefix } from "../auth/api-key.crypto.js";
import { DatabaseService } from "../database/database.service.js";
import { apiKeys } from "../database/schema.js";

export interface ApiKeyMetadata {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly keyPrefix: ApiKeyPrefix;
  readonly lastUsedAt: Date | null;
  readonly revokedAt: Date | null;
  readonly createdBy: string | null;
  readonly createdAt: Date;
}

export interface CreateApiKeyInsert {
  readonly organizationId: string;
  readonly name: string;
  readonly keyPrefix: ApiKeyPrefix;
  readonly keyHash: ApiKeyHash;
  readonly createdBy: string | null;
}

export interface RevocableApiKeyRecord {
  readonly metadata: ApiKeyMetadata;
  readonly keyHash: ApiKeyHash;
}

export interface ApiKeysRepository {
  insert(input: CreateApiKeyInsert): Promise<ApiKeyMetadata>;
  listByOrganization(organizationId: string): Promise<ApiKeyMetadata[]>;
  findByIdForOrg(id: string, organizationId: string): Promise<RevocableApiKeyRecord | null>;
  markRevoked(id: string, organizationId: string, revokedAt: Date): Promise<ApiKeyMetadata | null>;
}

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

function toApiKeyMetadata(row: {
  id: string;
  organizationId: string;
  name: string;
  keyPrefix: string;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  createdBy: string | null;
  createdAt: Date;
}): ApiKeyMetadata {
  return {
    id: row.id,
    organizationId: row.organizationId,
    name: row.name,
    keyPrefix: row.keyPrefix as ApiKeyPrefix,
    lastUsedAt: row.lastUsedAt,
    revokedAt: row.revokedAt,
    createdBy: row.createdBy,
    createdAt: row.createdAt,
  };
}

@Injectable()
export class DrizzleApiKeysRepository implements ApiKeysRepository {
  constructor(private readonly database: DatabaseService) {}

  async insert(input: CreateApiKeyInsert): Promise<ApiKeyMetadata> {
    const [row] = await this.database.db
      .insert(apiKeys)
      .values({
        organizationId: input.organizationId,
        name: input.name,
        keyPrefix: input.keyPrefix,
        keyHash: input.keyHash,
        createdBy: input.createdBy,
      })
      .returning(SAFE_API_KEY_COLUMNS);

    if (!row) {
      throw new Error("Failed to insert API key");
    }

    return toApiKeyMetadata(row);
  }

  async listByOrganization(organizationId: string): Promise<ApiKeyMetadata[]> {
    const rows = await this.database.db
      .select(SAFE_API_KEY_COLUMNS)
      .from(apiKeys)
      .where(eq(apiKeys.organizationId, organizationId))
      .orderBy(desc(apiKeys.createdAt));

    return rows.map(toApiKeyMetadata);
  }

  async findByIdForOrg(id: string, organizationId: string): Promise<RevocableApiKeyRecord | null> {
    const rows = await this.database.db
      .select({
        ...SAFE_API_KEY_COLUMNS,
        keyHash: apiKeys.keyHash,
      })
      .from(apiKeys)
      .where(and(eq(apiKeys.id, id), eq(apiKeys.organizationId, organizationId)))
      .limit(1);

    const row = rows[0];
    if (!row) {
      return null;
    }

    return {
      metadata: toApiKeyMetadata(row),
      keyHash: row.keyHash as ApiKeyHash,
    };
  }

  async markRevoked(
    id: string,
    organizationId: string,
    revokedAt: Date,
  ): Promise<ApiKeyMetadata | null> {
    const [row] = await this.database.db
      .update(apiKeys)
      .set({ revokedAt })
      .where(
        and(
          eq(apiKeys.id, id),
          eq(apiKeys.organizationId, organizationId),
          isNull(apiKeys.revokedAt),
        ),
      )
      .returning(SAFE_API_KEY_COLUMNS);

    return row ? toApiKeyMetadata(row) : null;
  }
}
