import { ForbiddenException, Injectable } from "@nestjs/common";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { IpProfileService } from "../correlation/ip-profile.service.js";
import { DatabaseService } from "../database/database.service.js";
import { IncidentsService } from "../incidents/incidents.service.js";
import { LogsService } from "../logs/logs.service.js";
import { MitigationsService } from "../soar/mitigations.service.js";

const TELEMETRY_RESET_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

function assertCanResetTelemetry(auth: VerifiedUserAuth): void {
  if (!TELEMETRY_RESET_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException("Only organization owners and admins can reset telemetry");
  }
}

export interface ResetTelemetryResponse {
  readonly cleared: true;
  readonly logsDeleted: number;
  readonly incidentsDeleted: number;
  readonly mitigationsDeleted: number;
}

@Injectable()
export class TelemetryResetService {
  constructor(
    private readonly database: DatabaseService,
    private readonly logs: LogsService,
    private readonly mitigations: MitigationsService,
    private readonly incidents: IncidentsService,
    private readonly ipProfiles: IpProfileService,
  ) {}

  async resetTelemetry(auth: VerifiedUserAuth): Promise<ResetTelemetryResponse> {
    assertCanResetTelemetry(auth);

    const orgId = auth.organizationId;
    const { logsDeleted, mitigationsDeleted, incidentsDeleted } =
      await this.database.db.transaction(async (tx) => {
        const deletedLogs = await this.logs.deleteAllForOrganization(orgId, tx);
        const deletedMitigations = await this.mitigations.deleteAllExceptLiveBlocks(orgId, tx);
        const deletedIncidents = await this.incidents.deleteAllForOrganization(orgId, tx);
        return {
          logsDeleted: deletedLogs,
          mitigationsDeleted: deletedMitigations,
          incidentsDeleted: deletedIncidents,
        };
      });

    await this.ipProfiles.clearOrganizationProfiles(orgId);

    return {
      cleared: true,
      logsDeleted,
      incidentsDeleted,
      mitigationsDeleted,
    };
  }
}
