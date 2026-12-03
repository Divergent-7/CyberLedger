import { isIP } from "node:net";

import { Controller, Get, Query, UseGuards } from "@nestjs/common";
import { z } from "zod";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import { type ListLogsResponse, LogsService } from "./logs.service.js";

const LogSourceLayerSchema = z.enum(["firewall", "nginx", "custom_app", "linux_auth"]);
const LogOutcomeSchema = z.enum(["success", "failure", "allowed", "denied", "unknown"]);

const IsoDateSchema = z
  .string()
  .trim()
  .refine((value) => !Number.isNaN(Date.parse(value)), "Expected a valid ISO-8601 timestamp")
  .transform((value) => new Date(value));

const ListLogsQuerySchema = z
  .object({
    source_layer: LogSourceLayerSchema.optional(),
    src_ip: z
      .string()
      .trim()
      .refine((value) => isIP(value) !== 0, "Expected a valid IPv4 or IPv6 address")
      .optional(),
    host_id: UuidSchema.optional(),
    incident_id: UuidSchema.optional(),
    outcome: LogOutcomeSchema.optional(),
    search: z.string().trim().min(1).max(200).optional(),
    from: IsoDateSchema.optional(),
    to: IsoDateSchema.optional(),
    limit: z.coerce.number().int().min(1).max(200).default(50),
    offset: z.coerce.number().int().min(0).default(0),
  })
  .refine((query) => !query.from || !query.to || query.from.getTime() <= query.to.getTime(), {
    message: "'from' must be earlier than or equal to 'to'",
    path: ["from"],
  });

@Controller("api/v1/logs")
@UseGuards(NeonAuthGuard)
export class LogsController {
  constructor(private readonly logsService: LogsService) {}

  @Get()
  async list(
    @CurrentUser() auth: VerifiedUserAuth,
    @Query() query: unknown,
  ): Promise<ListLogsResponse> {
    const parsed = parseOrThrowBadRequest(ListLogsQuerySchema, query);
    return this.logsService.list(auth.organizationId, {
      sourceLayer: parsed.source_layer,
      srcIp: parsed.src_ip,
      hostId: parsed.host_id,
      incidentId: parsed.incident_id,
      outcome: parsed.outcome,
      search: parsed.search,
      from: parsed.from,
      to: parsed.to,
      limit: parsed.limit,
      offset: parsed.offset,
    });
  }
}
