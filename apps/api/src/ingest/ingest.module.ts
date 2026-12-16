import { Module } from "@nestjs/common";

import { ApiKeysModule } from "../api-keys/api-keys.module.js";
import { CorrelationModule } from "../correlation/correlation.module.js";
import { HostsModule } from "../hosts/hosts.module.js";
import { IncidentsModule } from "../incidents/incidents.module.js";
import { LogsModule } from "../logs/logs.module.js";
import { SettingsModule } from "../settings/settings.module.js";
import { SoarModule } from "../soar/soar.module.js";
import { IngestProcessorService } from "./ingest-processor.service.js";
import { IngestController } from "./ingest.controller.js";
import { IngestQueueService } from "./ingest.queue.js";

@Module({
  imports: [
    ApiKeysModule,
    CorrelationModule,
    HostsModule,
    IncidentsModule,
    LogsModule,
    SettingsModule,
    SoarModule,
  ],
  controllers: [IngestController],
  providers: [IngestQueueService, IngestProcessorService],
  exports: [IngestQueueService, IngestProcessorService],
})
export class IngestModule {}
