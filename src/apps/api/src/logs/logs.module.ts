import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { LogsController } from "./logs.controller.js";
import { LogsService } from "./logs.service.js";

@Module({
  imports: [AuthModule],
  controllers: [LogsController],
  providers: [LogsService],
  exports: [LogsService],
})
export class LogsModule {}
