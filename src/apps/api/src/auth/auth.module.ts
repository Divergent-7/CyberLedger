import { Module } from "@nestjs/common";

import { ApiKeyGuard } from "./api-key.guard.js";
import { NeonAuthGuard } from "./neon-auth.guard.js";
import { NeonJwksVerifier } from "./neon-jwks.verifier.js";
import { OrgMembershipService } from "./org-membership.service.js";
import { RedisApiKeyCache } from "./redis-api-key.cache.js";

@Module({
  providers: [NeonJwksVerifier, OrgMembershipService, RedisApiKeyCache, NeonAuthGuard, ApiKeyGuard],
  exports: [NeonJwksVerifier, OrgMembershipService, RedisApiKeyCache, NeonAuthGuard, ApiKeyGuard],
})
export class AuthModule {}
