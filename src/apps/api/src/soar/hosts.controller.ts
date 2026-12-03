import { Controller, Get, UseGuards } from "@nestjs/common";
import { asc, desc, eq } from "drizzle-orm";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { DatabaseService } from "../database/database.service.js";
import { type HostRow, hosts } from "../database/schema.js";

@Controller("api/v1/hosts")
@UseGuards(NeonAuthGuard)
export class HostsController {
  constructor(private readonly database: DatabaseService) {}

  @Get()
  async list(@CurrentUser() auth: VerifiedUserAuth): Promise<{ hosts: HostRow[] }> {
    const items = await this.database.db
      .select()
      .from(hosts)
      .where(eq(hosts.organizationId, auth.organizationId))
      .orderBy(asc(hosts.status), desc(hosts.lastSeenAt), asc(hosts.hostname));

    return { hosts: items };
  }
}
