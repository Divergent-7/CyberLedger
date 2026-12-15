import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { CorrelationModule } from "../correlation/correlation.module.js";
import { LogsModule } from "../logs/logs.module.js";
import { IncidentsController } from "./incidents.controller.js";
import { IncidentsService } from "./incidents.service.js";

@Module({
  imports: [AuthModule, CorrelationModule, LogsModule],
  controllers: [IncidentsController],
  providers: [IncidentsService],
  exports: [IncidentsService],
})
export class IncidentsModule {}
