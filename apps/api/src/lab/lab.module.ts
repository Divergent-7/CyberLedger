import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { LogsModule } from "../logs/logs.module.js";
import { LabTrainingService } from "./lab-training.service.js";
import { LabController } from "./lab.controller.js";

@Module({
  imports: [AuthModule, LogsModule],
  controllers: [LabController],
  providers: [LabTrainingService],
})
export class LabModule {}
