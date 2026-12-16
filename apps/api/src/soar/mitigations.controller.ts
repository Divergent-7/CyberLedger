import {
  BlockIpBodySchema,
  IpSchema,
  MitigationActionSchema,
  UnblockIpBodySchema,
} from "@cyberledger/contracts";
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
import { parseOrThrowBadRequest } from "../common/validation.js";
import { MitigationsService, type MitigationWithDeliveries } from "./mitigations.service.js";

const ListMitigationsQuerySchema = z.object({
  target_ip: IpSchema.optional(),
  action: MitigationActionSchema.optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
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
