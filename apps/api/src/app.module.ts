import { Module } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import { ThrottlerGuard, ThrottlerModule } from "@nestjs/throttler";
import { LoggerModule } from "nestjs-pino";

import { AllowlistsModule } from "./allowlists/allowlists.module.js";
import { ApiKeysModule } from "./api-keys/api-keys.module.js";
import { AuthModule } from "./auth/auth.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { DeviceAuthModule } from "./device-auth/device-auth.module.js";
import { HealthController } from "./health/health.controller.js";
import { HostsModule } from "./hosts/hosts.module.js";
import { IncidentsModule } from "./incidents/incidents.module.js";
import { IngestModule } from "./ingest/ingest.module.js";
import { LabModule } from "./lab/lab.module.js";
import { LogsModule } from "./logs/logs.module.js";
import { PersonalTokensModule } from "./personal-tokens/personal-tokens.module.js";
import { RealtimeBusModule } from "./realtime/realtime-bus.module.js";
import { RealtimeModule } from "./realtime/realtime.module.js";
import { RedisModule } from "./redis/redis.module.js";
import { RedisService } from "./redis/redis.service.js";
import { SettingsModule } from "./settings/settings.module.js";
import { SoarModule } from "./soar/soar.module.js";
import { TelemetryResetModule } from "./telemetry-reset/telemetry-reset.module.js";
import { RedisThrottlerStorage } from "./throttler/redis-throttler.storage.js";

@Module({
  imports: [
    LoggerModule.forRoot({
      pinoHttp: {
        level: process.env.LOG_LEVEL ?? (process.env.NODE_ENV === "production" ? "info" : "debug"),
        redact: {
          paths: ["req.headers.authorization", 'req.headers["x-api-key"]', "req.headers.cookie"],
          censor: "[REDACTED]",
        },
        autoLogging: {
          ignore: (req) => req.url === "/health",
        },
        transport:
          process.env.NODE_ENV !== "production" && process.stdout.isTTY
            ? { target: "pino-pretty", options: { singleLine: true } }
            : undefined,
      },
    }),
    DatabaseModule,
    RedisModule,
    AuthModule,
    ThrottlerModule.forRootAsync({
      imports: [RedisModule],
      inject: [RedisService],
      useFactory: (redis: RedisService) => ({
        throttlers: [{ name: "default", ttl: 60_000, limit: 120 }],
        storage: new RedisThrottlerStorage(redis),
      }),
    }),
    RealtimeBusModule,
    ApiKeysModule,
    DeviceAuthModule,
    PersonalTokensModule,
    AllowlistsModule,
    HostsModule,
    IncidentsModule,
    LogsModule,
    LabModule,
    SettingsModule,
    SoarModule,
    IngestModule,
    RealtimeModule,
    TelemetryResetModule,
  ],
  controllers: [HealthController],
  providers: [
    {
      provide: APP_GUARD,
      useClass: ThrottlerGuard,
    },
  ],
})
export class AppModule {}
