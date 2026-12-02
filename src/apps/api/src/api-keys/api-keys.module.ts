import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module";
import { ApiKeysController } from "./api-keys.controller";
import { DrizzleApiKeysRepository } from "./api-keys.repository";
import { ApiKeysService } from "./api-keys.service";

@Module({
  imports: [AuthModule],
  controllers: [ApiKeysController],
  providers: [DrizzleApiKeysRepository, ApiKeysService],
  exports: [ApiKeysService],
})
export class ApiKeysModule {}
