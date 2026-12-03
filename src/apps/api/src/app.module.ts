import { Module } from "@nestjs/common";

import { ApiKeysModule } from "./api-keys/api-keys.module.js";
import { DatabaseModule } from "./database/database.module.js";
import { HealthController } from "./health/health.controller.js";
import { RedisModule } from "./redis/redis.module.js";

@Module({
  imports: [DatabaseModule, RedisModule, ApiKeysModule],
  controllers: [HealthController],
})
export class AppModule {}
