import { Module } from "@nestjs/common";

import { PersonalTokensService } from "../personal-tokens/personal-tokens.service.js";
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
    NeonAuthProxyService,
    PersonalTokensService,
  ],
  exports: [
    NeonJwksVerifier,
    OrgMembershipService,
    RedisApiKeyCache,
    NeonAuthGuard,
    NeonAuthProxyService,
    PersonalTokensService,
  ],
})
export class AuthModule {}
