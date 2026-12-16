import { Global, Module } from "@nestjs/common";

import { RealtimeBusService } from "./realtime-bus.service.js";

@Global()
@Module({
  providers: [RealtimeBusService],
  exports: [RealtimeBusService],
})
export class RealtimeBusModule {}
