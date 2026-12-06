import {
  IncidentSeveritySchema,
  IncidentStatusSchema,
  IpSchema,
  UpdateIncidentStatusSchema,
} from "@cyberledger/contracts";
import { Body, Controller, Get, Param, Patch, Query, UseGuards } from "@nestjs/common";
import { z } from "zod";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import type { IncidentRow } from "../database/schema.js";
import { type IncidentDetailResponse, IncidentsService } from "./incidents.service.js";

const ListIncidentsQuerySchema = z.object({
  status: IncidentStatusSchema.optional(),
  severity: IncidentSeveritySchema.optional(),
  attacker_ip: IpSchema.optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

@Controller("api/v1/incidents")
@UseGuards(NeonAuthGuard)
export class IncidentsController {
  constructor(private readonly incidentsService: IncidentsService) {}

  @Get()
  async list(
    @CurrentUser() auth: VerifiedUserAuth,
    @Query() query: unknown,
  ): Promise<{ incidents: IncidentRow[] }> {
    const parsed = parseOrThrowBadRequest(ListIncidentsQuerySchema, query);
    const items = await this.incidentsService.list(auth.organizationId, {
      status: parsed.status,
      severity: parsed.severity,
      attackerIp: parsed.attacker_ip,
      limit: parsed.limit,
      offset: parsed.offset,
    });
    return { incidents: items };
  }

  @Get(":id")
  async getById(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("id") rawId: string,
  ): Promise<IncidentDetailResponse> {
    const id = parseOrThrowBadRequest(UuidSchema, rawId);
    return this.incidentsService.getById(auth.organizationId, id);
  }

  @Patch(":id/status")
  async updateStatus(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("id") rawId: string,
    @Body() body: unknown,
  ): Promise<IncidentRow> {
    const id = parseOrThrowBadRequest(UuidSchema, rawId);
    const { status } = parseOrThrowBadRequest(UpdateIncidentStatusSchema, body);
    return this.incidentsService.updateStatus(auth, id, status);
  }
}
