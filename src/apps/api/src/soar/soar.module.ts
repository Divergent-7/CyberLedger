import { Module } from "@nestjs/common";

import { AllowlistsModule } from "../allowlists/allowlists.module.js";
import { AuthModule } from "../auth/auth.module.js";
import { HostsController } from "./hosts.controller.js";
import { MitigationsController } from "./mitigations.controller.js";
import { MitigationsService } from "./mitigations.service.js";
import { SoarQueueService } from "./soar.queue.js";

@Module({
  imports: [AuthModule, AllowlistsModule],
  controllers: [MitigationsController, HostsController],
  providers: [SoarQueueService, MitigationsService],
  exports: [SoarQueueService, MitigationsService],
})
export class SoarModule {}
