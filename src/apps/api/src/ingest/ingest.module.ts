import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { CorrelationModule } from "../correlation/correlation.module.js";
import { IncidentsModule } from "../incidents/incidents.module.js";
import { SoarModule } from "../soar/soar.module.js";
import { IngestProcessorService } from "./ingest-processor.service.js";
import { IngestController } from "./ingest.controller.js";
import { IngestQueueService } from "./ingest.queue.js";

@Module({
  imports: [AuthModule, CorrelationModule, IncidentsModule, SoarModule],
  controllers: [IngestController],
  providers: [IngestQueueService, IngestProcessorService],
  exports: [IngestQueueService, IngestProcessorService],
})
export class IngestModule {}
