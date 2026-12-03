import { Module } from "@nestjs/common";

import { AllowlistsModule } from "./allowlists/allowlists.module.js";
import { ApiKeysModule } from "./api-keys/api-keys.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { HealthController } from "./health/health.controller.js";
import { IncidentsModule } from "./incidents/incidents.module.js";
import { IngestModule } from "./ingest/ingest.module.js";
import { RealtimeBusModule } from "./realtime/realtime-bus.module.js";
import { RealtimeModule } from "./realtime/realtime.module.js";
import { RedisModule } from "./redis/redis.module.js";
import { SoarModule } from "./soar/soar.module.js";

@Module({
  imports: [
    DatabaseModule,
    RedisModule,
    RealtimeBusModule,
    ApiKeysModule,
    AllowlistsModule,
    IncidentsModule,
    SoarModule,
    IngestModule,
    RealtimeModule,
  ],
  controllers: [HealthController],
})
export class AppModule {}
