import { Controller, Delete, Get, Param, UseGuards } from "@nestjs/common";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import type { HostRow } from "../database/schema.js";
import { HostsService } from "./hosts.service.js";

@Controller("api/v1/hosts")
@UseGuards(NeonAuthGuard)
export class HostsController {
  constructor(private readonly hostsService: HostsService) {}

  @Get()
  async list(@CurrentUser() auth: VerifiedUserAuth): Promise<{ hosts: HostRow[] }> {
    const items = await this.hostsService.listByOrganization(auth.organizationId);
    return { hosts: items };
  }

  @Delete(":id")
  async remove(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("id") id: string,
  ): Promise<{ host: HostRow }> {
    const hostId = parseOrThrowBadRequest(UuidSchema, id);
    const host = await this.hostsService.deleteHost(auth, hostId);
    return { host };
  }
}
