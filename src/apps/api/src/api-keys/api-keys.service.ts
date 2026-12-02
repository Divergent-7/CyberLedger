import { ForbiddenException, Inject, Injectable, NotFoundException } from "@nestjs/common";

import { type ApiKeyPrefix, generateApiKey, type RawApiKey } from "../auth/api-key.crypto.js";
import type { ApiKeyCache, VerifiedUserAuth } from "../auth/auth.types.js";
import { RedisApiKeyCache } from "../auth/redis-api-key.cache.js";
import {
  type ApiKeyMetadata,
  type ApiKeysRepository,
  DrizzleApiKeysRepository,
} from "./api-keys.repository.js";

export interface CreatedApiKeyResponse {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly keyPrefix: ApiKeyPrefix;
  readonly apiKey: RawApiKey;
  readonly createdBy: string | null;
  readonly createdAt: Date;
}

const API_KEY_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

function assertCanManageApiKeys(auth: VerifiedUserAuth): void {
  if (!API_KEY_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException("Only organization owners and admins can manage API keys");
  }
}

@Injectable()
export class ApiKeysService {
  constructor(
    @Inject(DrizzleApiKeysRepository) private readonly repository: ApiKeysRepository,
    @Inject(RedisApiKeyCache) private readonly cache: ApiKeyCache,
  ) {}

  async create(auth: VerifiedUserAuth, name: string): Promise<CreatedApiKeyResponse> {
    assertCanManageApiKeys(auth);

    const generated = generateApiKey();
    const inserted = await this.repository.insert({
      organizationId: auth.organizationId,
      name,
      keyPrefix: generated.keyPrefix,
      keyHash: generated.keyHash,
      createdBy: auth.userId,
    });

    return {
      id: inserted.id,
      organizationId: inserted.organizationId,
      name: inserted.name,
      keyPrefix: inserted.keyPrefix,
      apiKey: generated.rawKey,
      createdBy: inserted.createdBy,
      createdAt: inserted.createdAt,
    };
  }

  async list(organizationId: string): Promise<ApiKeyMetadata[]> {
    return this.repository.listByOrganization(organizationId);
  }

  async revoke(auth: VerifiedUserAuth, id: string): Promise<ApiKeyMetadata> {
    assertCanManageApiKeys(auth);

    const existing = await this.repository.findByIdForOrg(id, auth.organizationId);
    if (!existing) {
      throw new NotFoundException("API key not found");
    }

    if (existing.metadata.revokedAt !== null) {
      await this.cache.del(existing.keyHash);
      return existing.metadata;
    }

    const revoked = await this.repository.markRevoked(id, auth.organizationId, new Date());
    await this.cache.del(existing.keyHash);

    if (revoked) {
      return revoked;
    }

    const latest = await this.repository.findByIdForOrg(id, auth.organizationId);
    if (!latest) {
      throw new NotFoundException("API key not found");
    }
    return latest.metadata;
  }
}
