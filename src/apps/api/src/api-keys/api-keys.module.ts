import { Module } from "@nestjs/common";

import { ApiKeyGuard } from "../auth/api-key.guard.js";
import { AuthModule } from "../auth/auth.module.js";
import { ApiKeysController } from "./api-keys.controller.js";
import { ApiKeysService } from "./api-keys.service.js";

@Module({
  imports: [AuthModule],
  controllers: [ApiKeysController],
  providers: [ApiKeysService, ApiKeyGuard],
  exports: [AuthModule, ApiKeysService, ApiKeyGuard],
})
export class ApiKeysModule {}
