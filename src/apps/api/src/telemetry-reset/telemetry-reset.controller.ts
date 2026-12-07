import { Controller, HttpCode, HttpStatus, Post, UseGuards } from "@nestjs/common";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { type ResetTelemetryResponse, TelemetryResetService } from "./telemetry-reset.service.js";

@Controller("api/v1/settings")
@UseGuards(NeonAuthGuard)
export class TelemetryResetController {
  constructor(private readonly telemetryResetService: TelemetryResetService) {}

  @Post("reset-telemetry")
  @HttpCode(HttpStatus.OK)
  async resetTelemetry(@CurrentUser() auth: VerifiedUserAuth): Promise<ResetTelemetryResponse> {
    return this.telemetryResetService.resetTelemetry(auth);
  }
}
