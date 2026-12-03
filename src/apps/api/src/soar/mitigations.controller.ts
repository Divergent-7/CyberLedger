import { isIP } from "node:net";

import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Query,
  UseGuards,
} from "@nestjs/common";
import { z } from "zod";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import { MitigationsService, type MitigationWithDeliveries } from "./mitigations.service.js";

const IpSchema = z
  .string()
  .trim()
  .refine((value) => isIP(value) !== 0, "Expected a valid IPv4 or IPv6 address");

const ListMitigationsQuerySchema = z.object({
  target_ip: IpSchema.optional(),
  action: z.enum(["block", "unblock"]).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

const BlockIpBodySchema = z.object({
  target_ip: IpSchema,
  incident_id: UuidSchema.nullable().optional(),
  duration_minutes: z.number().int().min(1).max(43_200).nullable().optional(),
});

const UnblockIpBodySchema = z.object({
  target_ip: IpSchema,
  incident_id: UuidSchema.nullable().optional(),
});

@Controller("api/v1/mitigations")
@UseGuards(NeonAuthGuard)
export class MitigationsController {
  constructor(private readonly mitigationsService: MitigationsService) {}

  @Get()
  async list(
    @CurrentUser() auth: VerifiedUserAuth,
    @Query() query: unknown,
  ): Promise<{ mitigations: MitigationWithDeliveries[] }> {
    const parsed = parseOrThrowBadRequest(ListMitigationsQuerySchema, query);
    const items = await this.mitigationsService.list(auth.organizationId, {
      targetIp: parsed.target_ip,
      action: parsed.action,
      limit: parsed.limit,
      offset: parsed.offset,
    });
    return { mitigations: items };
  }

  @Post("block")
  @HttpCode(HttpStatus.CREATED)
  async block(
    @CurrentUser() auth: VerifiedUserAuth,
    @Body() body: unknown,
  ): Promise<MitigationWithDeliveries> {
    const parsed = parseOrThrowBadRequest(BlockIpBodySchema, body);
    return this.mitigationsService.createManualBlock(auth, {
      targetIp: parsed.target_ip,
      incidentId: parsed.incident_id,
      durationMinutes: parsed.duration_minutes,
    });
  }

  @Post("unblock")
  @HttpCode(HttpStatus.CREATED)
  async unblock(
    @CurrentUser() auth: VerifiedUserAuth,
    @Body() body: unknown,
  ): Promise<MitigationWithDeliveries> {
    const parsed = parseOrThrowBadRequest(UnblockIpBodySchema, body);
    return this.mitigationsService.createManualUnblock(auth, {
      targetIp: parsed.target_ip,
      incidentId: parsed.incident_id,
    });
  }
}
