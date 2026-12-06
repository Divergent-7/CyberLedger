import { UpdateSettingsBodySchema } from "@cyberledger/contracts";
import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Patch,
  Post,
  UseGuards,
} from "@nestjs/common";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest } from "../common/validation.js";
import type { OrganizationSettingsRow } from "../database/schema.js";
import {
  type OrganizationSettingsResponse,
  type ResetTelemetryResponse,
  SettingsService,
} from "./settings.service.js";

@Controller("api/v1/settings")
@UseGuards(NeonAuthGuard)
export class SettingsController {
  constructor(private readonly settingsService: SettingsService) {}

  @Get()
  async get(@CurrentUser() auth: VerifiedUserAuth): Promise<OrganizationSettingsResponse> {
    return this.settingsService.get(auth.organizationId);
  }

  @Patch()
  async update(
    @CurrentUser() auth: VerifiedUserAuth,
    @Body() body: unknown,
  ): Promise<OrganizationSettingsRow> {
    const parsed = parseOrThrowBadRequest(UpdateSettingsBodySchema, body);
    return this.settingsService.update(auth, {
      autoBlockEnabled: parsed.auto_block_enabled,
      autoBlockThreshold: parsed.auto_block_threshold,
      defaultBlockDurationMin: parsed.default_block_duration_min,
      noiseFilterEnabled: parsed.noise_filter_enabled,
      noiseFilterRules: parsed.noise_filter_rules,
      customFieldMappings: parsed.custom_field_mappings,
    });
  }

  @Post("reset-telemetry")
  @HttpCode(HttpStatus.OK)
  async resetTelemetry(@CurrentUser() auth: VerifiedUserAuth): Promise<ResetTelemetryResponse> {
    return this.settingsService.resetTelemetry(auth);
  }
}
