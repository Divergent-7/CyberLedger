import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { CorrelationModule } from "../correlation/correlation.module.js";
import { IncidentsModule } from "../incidents/incidents.module.js";
import { LogsModule } from "../logs/logs.module.js";
import { SoarModule } from "../soar/soar.module.js";
import { TelemetryResetController } from "./telemetry-reset.controller.js";
import { TelemetryResetService } from "./telemetry-reset.service.js";

@Module({
  imports: [AuthModule, CorrelationModule, IncidentsModule, LogsModule, SoarModule],
  controllers: [TelemetryResetController],
  providers: [TelemetryResetService],
  exports: [TelemetryResetService],
})
export class TelemetryResetModule {}
