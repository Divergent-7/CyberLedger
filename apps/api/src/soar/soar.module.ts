import { Module } from "@nestjs/common";

import { AllowlistsModule } from "../allowlists/allowlists.module.js";
import { AuthModule } from "../auth/auth.module.js";
import { HostsModule } from "../hosts/hosts.module.js";
import { IncidentsModule } from "../incidents/incidents.module.js";
import { SettingsModule } from "../settings/settings.module.js";
import { MitigationsController } from "./mitigations.controller.js";
import { MitigationsService } from "./mitigations.service.js";
import { SoarQueueService } from "./soar.queue.js";

@Module({
  imports: [AuthModule, AllowlistsModule, HostsModule, IncidentsModule, SettingsModule],
  controllers: [MitigationsController],
  providers: [SoarQueueService, MitigationsService],
  exports: [SoarQueueService, MitigationsService],
})
export class SoarModule {}
