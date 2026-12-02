import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { ApiKeysController } from "./api-keys.controller.js";
import { DrizzleApiKeysRepository } from "./api-keys.repository.js";
import { ApiKeysService } from "./api-keys.service.js";

@Module({
  imports: [AuthModule],
  controllers: [ApiKeysController],
  providers: [DrizzleApiKeysRepository, ApiKeysService],
  exports: [ApiKeysService],
})
export class ApiKeysModule {}
