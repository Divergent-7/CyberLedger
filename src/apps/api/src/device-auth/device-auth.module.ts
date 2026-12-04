import { Module } from "@nestjs/common";

import { ApiKeysModule } from "../api-keys/api-keys.module.js";
import { AuthModule } from "../auth/auth.module.js";
import { DeviceAuthController } from "./device-auth.controller.js";
import { DeviceAuthService } from "./device-auth.service.js";

@Module({
  imports: [AuthModule, ApiKeysModule],
  controllers: [DeviceAuthController],
  providers: [DeviceAuthService],
  exports: [DeviceAuthService],
})
export class DeviceAuthModule {}
