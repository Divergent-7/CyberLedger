import { Module } from "@nestjs/common";

import { DatabaseModule } from "./database/database.module.js";
import { IngestProcessorService } from "./ingest/ingest-processor.service.js";
import { IngestWorkerService } from "./ingest/ingest-worker.service.js";
import { RedisModule } from "./redis/redis.module.js";

@Module({
  imports: [DatabaseModule, RedisModule],
  providers: [IngestProcessorService, IngestWorkerService],
})
export class WorkerModule {}
