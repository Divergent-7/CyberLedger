import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { IngestProcessorService } from "./ingest-processor.service.js";
import { IngestController } from "./ingest.controller.js";
import { IngestQueueService } from "./ingest.queue.js";

@Module({
  imports: [AuthModule],
  controllers: [IngestController],
  providers: [IngestQueueService, IngestProcessorService],
  exports: [IngestQueueService, IngestProcessorService],
})
export class IngestModule {}
