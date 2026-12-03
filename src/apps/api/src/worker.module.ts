import { Module } from "@nestjs/common";

import { AllowlistsService } from "./allowlists/allowlists.service.js";
import { CorrelationModule } from "./correlation/correlation.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { IncidentsService } from "./incidents/incidents.service.js";
import { IngestProcessorService } from "./ingest/ingest-processor.service.js";
import { IngestWorkerService } from "./ingest/ingest-worker.service.js";
import { RealtimeBusModule } from "./realtime/realtime-bus.module.js";
import { RedisModule } from "./redis/redis.module.js";
import { MitigationsService } from "./soar/mitigations.service.js";
import { SoarWorkerService } from "./soar/soar-worker.service.js";
import { SoarQueueService } from "./soar/soar.queue.js";

@Module({
  imports: [DatabaseModule, RedisModule, RealtimeBusModule, CorrelationModule],
  providers: [
    AllowlistsService,
    SoarQueueService,
    MitigationsService,
    IncidentsService,
    IngestProcessorService,
    IngestWorkerService,
    SoarWorkerService,
  ],
})
export class WorkerModule {}
