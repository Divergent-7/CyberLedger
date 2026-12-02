import { Module } from "@nestjs/common";

import { ApiKeysModule } from "./api-keys/api-keys.module";
import { DatabaseModule } from "./database/database.module";
import { HealthController } from "./health/health.controller";
import { RedisModule } from "./redis/redis.module";

@Module({
  imports: [DatabaseModule, RedisModule, ApiKeysModule],
  controllers: [HealthController],
})
export class AppModule {}
