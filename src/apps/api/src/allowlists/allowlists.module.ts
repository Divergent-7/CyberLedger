import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { AllowlistsController } from "./allowlists.controller.js";
import { AllowlistsService } from "./allowlists.service.js";

@Module({
  imports: [AuthModule],
  controllers: [AllowlistsController],
  providers: [AllowlistsService],
  exports: [AllowlistsService],
})
export class AllowlistsModule {}
