import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { HostsController } from "./hosts.controller.js";
import { HostsService } from "./hosts.service.js";

@Module({
  imports: [AuthModule],
  controllers: [HostsController],
  providers: [HostsService],
  exports: [HostsService],
})
export class HostsModule {}
