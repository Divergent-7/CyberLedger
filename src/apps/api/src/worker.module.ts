import { Module } from "@nestjs/common";

import { AllowlistsService } from "./allowlists/allowlists.service.js";
import { CorrelationModule } from "./correlation/correlation.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { HostsService } from "./hosts/hosts.service.js";
import { IncidentsService } from "./incidents/incidents.service.js";
import { IngestProcessorService } from "./ingest/ingest-processor.service.js";
import { IngestWorkerService } from "./ingest/ingest-worker.service.js";
import { LogsService } from "./logs/logs.service.js";
import { RealtimeBusModule } from "./realtime/realtime-bus.module.js";
import { RedisModule } from "./redis/redis.module.js";
import { SettingsService } from "./settings/settings.service.js";
import { MitigationsService } from "./soar/mitigations.service.js";
import { SoarWorkerService } from "./soar/soar-worker.service.js";
import { SoarQueueService } from "./soar/soar.queue.js";

@Module({
  imports: [DatabaseModule, RedisModule, RealtimeBusModule, CorrelationModule],
  providers: [
    AllowlistsService,
    HostsService,
    LogsService,
    SettingsService,
    SoarQueueService,
    IncidentsService,
    MitigationsService,
    IngestProcessorService,
    IngestWorkerService,
    SoarWorkerService,
  ],
})
export class WorkerModule {}
