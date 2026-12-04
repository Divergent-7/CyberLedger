import { Module } from "@nestjs/common";

import { AllowlistsModule } from "./allowlists/allowlists.module.js";
import { ApiKeysModule } from "./api-keys/api-keys.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { DeviceAuthModule } from "./device-auth/device-auth.module.js";
import { HealthController } from "./health/health.controller.js";
import { IncidentsModule } from "./incidents/incidents.module.js";
import { IngestModule } from "./ingest/ingest.module.js";
import { LogsModule } from "./logs/logs.module.js";
import { RealtimeBusModule } from "./realtime/realtime-bus.module.js";
import { RealtimeModule } from "./realtime/realtime.module.js";
import { RedisModule } from "./redis/redis.module.js";
import { SettingsModule } from "./settings/settings.module.js";
import { SoarModule } from "./soar/soar.module.js";

@Module({
  imports: [
    DatabaseModule,
    RedisModule,
    RealtimeBusModule,
    ApiKeysModule,
    DeviceAuthModule,
    AllowlistsModule,
    IncidentsModule,
    LogsModule,
    SettingsModule,
    SoarModule,
    IngestModule,
    RealtimeModule,
  ],
  controllers: [HealthController],
})
export class AppModule {}
