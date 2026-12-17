import { ListLogsQuerySchema } from "@cyberledger/contracts";
import { Controller, Get, Query, UseGuards } from "@nestjs/common";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest } from "../common/validation.js";
import { type ListLogsResponse, LogsService } from "./logs.service.js";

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
      cursor: parsed.cursor,
    });
  }
}
