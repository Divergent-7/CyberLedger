import { Module } from "@nestjs/common";

import { AiTriageService } from "./ai-triage.service.js";
import { IpProfileService } from "./ip-profile.service.js";

@Module({
  providers: [IpProfileService, AiTriageService],
  exports: [IpProfileService, AiTriageService],
})
export class CorrelationModule {}
