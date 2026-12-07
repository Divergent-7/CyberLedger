import { Module } from "@nestjs/common";

import { ApiKeyGuard } from "./api-key.guard.js";
import { AuthBffController } from "./auth-bff.controller.js";
import { NeonAuthProxyService } from "./neon-auth-proxy.service.js";
import { NeonAuthGuard } from "./neon-auth.guard.js";
import { NeonJwksVerifier } from "./neon-jwks.verifier.js";
import { OrgMembershipService } from "./org-membership.service.js";
import { RedisApiKeyCache } from "./redis-api-key.cache.js";

@Module({
  controllers: [AuthBffController],
  providers: [
    NeonJwksVerifier,
    OrgMembershipService,
    RedisApiKeyCache,
    NeonAuthGuard,
    ApiKeyGuard,
    NeonAuthProxyService,
  ],
  exports: [
    NeonJwksVerifier,
    OrgMembershipService,
    RedisApiKeyCache,
    NeonAuthGuard,
    ApiKeyGuard,
    NeonAuthProxyService,
  ],
})
export class AuthModule {}
