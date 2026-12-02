import { Module } from "@nestjs/common";

import { ApiKeyGuard, DrizzleApiKeyLookup } from "./api-key.guard";
import { NeonAuthGuard } from "./neon-auth.guard";
import { NeonJwksVerifier } from "./neon-jwks.verifier";
import { OrgMembershipService } from "./org-membership.service";
import { RedisApiKeyCache } from "./redis-api-key.cache";

@Module({
  providers: [
    NeonJwksVerifier,
    OrgMembershipService,
    RedisApiKeyCache,
    DrizzleApiKeyLookup,
    NeonAuthGuard,
    ApiKeyGuard,
  ],
  exports: [
    NeonJwksVerifier,
    OrgMembershipService,
    RedisApiKeyCache,
    DrizzleApiKeyLookup,
    NeonAuthGuard,
    ApiKeyGuard,
  ],
})
export class AuthModule {}
