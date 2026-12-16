import { Module } from "@nestjs/common";

import { ApiKeysModule } from "../api-keys/api-keys.module.js";
import { AuthModule } from "../auth/auth.module.js";
import { HostsModule } from "../hosts/hosts.module.js";
import { SoarModule } from "../soar/soar.module.js";
import { RealtimeGatewayService } from "./realtime.gateway.js";

@Module({
  imports: [AuthModule, ApiKeysModule, HostsModule, SoarModule],
  providers: [RealtimeGatewayService],
  exports: [RealtimeGatewayService],
})
export class RealtimeModule {}
