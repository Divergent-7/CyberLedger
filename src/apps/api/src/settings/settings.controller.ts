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
import { z } from "zod";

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

const FieldCandidateListSchema = z
  .array(z.string().trim().min(1).max(64))
  .max(20, "At most 20 field aliases per normalized column");

const CustomFieldMappingsSchema = z
  .object({
    src_ip: FieldCandidateListSchema.optional(),
    src_port: FieldCandidateListSchema.optional(),
    dst_ip: FieldCandidateListSchema.optional(),
    dst_port: FieldCandidateListSchema.optional(),
    username: FieldCandidateListSchema.optional(),
    http_method: FieldCandidateListSchema.optional(),
    endpoint: FieldCandidateListSchema.optional(),
    status_code: FieldCandidateListSchema.optional(),
    action: FieldCandidateListSchema.optional(),
    outcome: FieldCandidateListSchema.optional(),
    severity_initial: FieldCandidateListSchema.optional(),
    service_name: FieldCandidateListSchema.optional(),
  })
  .strict();

const NoiseFilterRulesSchema = z
  .object({
    ignorePaths: z.array(z.string().trim().min(1).max(200)).max(100).optional(),
    ignoreExtensions: z.array(z.string().trim().min(1).max(32)).max(100).optional(),
    dropLevels: z.array(z.string().trim().min(1).max(32)).max(20).optional(),
  })
  .strict();

const UpdateSettingsBodySchema = z
  .object({
    auto_block_enabled: z.boolean().optional(),
    auto_block_threshold: z.number().int().min(1).max(100).optional(),
    default_block_duration_min: z.number().int().min(1).max(43_200).optional(),
    noise_filter_enabled: z.boolean().optional(),
    noise_filter_rules: NoiseFilterRulesSchema.optional(),
    custom_field_mappings: CustomFieldMappingsSchema.optional(),
  })
  .strict()
  .refine((body) => Object.values(body).some((value) => value !== undefined), {
    message: "At least one setting field must be provided",
  });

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
