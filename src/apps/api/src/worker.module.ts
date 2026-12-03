import { Module } from "@nestjs/common";

import { CorrelationModule } from "./correlation/correlation.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { IncidentsService } from "./incidents/incidents.service.js";
import { IngestProcessorService } from "./ingest/ingest-processor.service.js";
import { IngestWorkerService } from "./ingest/ingest-worker.service.js";
import { RedisModule } from "./redis/redis.module.js";

@Module({
  imports: [DatabaseModule, RedisModule, CorrelationModule],
  providers: [IncidentsService, IngestProcessorService, IngestWorkerService],
})
export class WorkerModule {}
