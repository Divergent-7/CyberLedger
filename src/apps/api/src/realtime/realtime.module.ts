import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { SoarModule } from "../soar/soar.module.js";
import { RealtimeGatewayService } from "./realtime.gateway.js";

@Module({
  imports: [AuthModule, SoarModule],
  providers: [RealtimeGatewayService],
  exports: [RealtimeGatewayService],
})
export class RealtimeModule {}
