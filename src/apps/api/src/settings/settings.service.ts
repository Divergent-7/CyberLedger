import { BadRequestException, ForbiddenException, Injectable } from "@nestjs/common";
import { eq, sql } from "drizzle-orm";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { DatabaseService } from "../database/database.service.js";
import {
  type CustomFieldMappings,
  type NewOrganizationSettingsRow,
  type NoiseFilterRules,
  organizationSettings,
  type OrganizationSettingsRow,
} from "../database/schema.js";

const SETTINGS_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

export const DEFAULT_ORGANIZATION_SETTINGS = {
  autoBlockEnabled: true,
  autoBlockThreshold: 90,
  defaultBlockDurationMin: 60,
  customFieldMappings: {} as CustomFieldMappings,
  noiseFilterEnabled: true,
  noiseFilterRules: {} as NoiseFilterRules,
} as const;

export type OrganizationSettingsResponse = Omit<
  OrganizationSettingsRow,
  "createdAt" | "updatedAt"
> & {
  readonly createdAt: Date | null;
  readonly updatedAt: Date | null;
};

export interface UpdateOrganizationSettingsInput {
  readonly autoBlockEnabled?: boolean;
  readonly autoBlockThreshold?: number;
  readonly defaultBlockDurationMin?: number;
  readonly noiseFilterEnabled?: boolean;
  readonly noiseFilterRules?: NoiseFilterRules;
  readonly customFieldMappings?: CustomFieldMappings;
}

function assertCanManageSettings(auth: VerifiedUserAuth): void {
  if (!SETTINGS_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException(
      "Only organization owners and admins can update organization settings",
    );
  }
}

@Injectable()
export class SettingsService {
  constructor(private readonly database: DatabaseService) {}

  async get(organizationId: string): Promise<OrganizationSettingsResponse> {
    const [row] = await this.database.db
      .select()
      .from(organizationSettings)
      .where(eq(organizationSettings.organizationId, organizationId))
      .limit(1);

    if (row) {
      return row;
    }

    return {
      organizationId,
      autoBlockEnabled: DEFAULT_ORGANIZATION_SETTINGS.autoBlockEnabled,
      autoBlockThreshold: DEFAULT_ORGANIZATION_SETTINGS.autoBlockThreshold,
      defaultBlockDurationMin: DEFAULT_ORGANIZATION_SETTINGS.defaultBlockDurationMin,
      customFieldMappings: { ...DEFAULT_ORGANIZATION_SETTINGS.customFieldMappings },
      noiseFilterEnabled: DEFAULT_ORGANIZATION_SETTINGS.noiseFilterEnabled,
      noiseFilterRules: { ...DEFAULT_ORGANIZATION_SETTINGS.noiseFilterRules },
      createdAt: null,
      updatedAt: null,
    };
  }

  async update(
    auth: VerifiedUserAuth,
    input: UpdateOrganizationSettingsInput,
  ): Promise<OrganizationSettingsRow> {
    assertCanManageSettings(auth);

    const insertValues: NewOrganizationSettingsRow = {
      organizationId: auth.organizationId,
    };
    const updateSet: Partial<
      Pick<
        NewOrganizationSettingsRow,
        | "autoBlockEnabled"
        | "autoBlockThreshold"
        | "defaultBlockDurationMin"
        | "noiseFilterEnabled"
        | "noiseFilterRules"
        | "customFieldMappings"
      >
    > = {};
    let hasChanges = false;

    if (input.autoBlockEnabled !== undefined) {
      insertValues.autoBlockEnabled = input.autoBlockEnabled;
      updateSet.autoBlockEnabled = input.autoBlockEnabled;
      hasChanges = true;
    }
    if (input.autoBlockThreshold !== undefined) {
      insertValues.autoBlockThreshold = input.autoBlockThreshold;
      updateSet.autoBlockThreshold = input.autoBlockThreshold;
      hasChanges = true;
    }
    if (input.defaultBlockDurationMin !== undefined) {
      insertValues.defaultBlockDurationMin = input.defaultBlockDurationMin;
      updateSet.defaultBlockDurationMin = input.defaultBlockDurationMin;
      hasChanges = true;
    }
    if (input.noiseFilterEnabled !== undefined) {
      insertValues.noiseFilterEnabled = input.noiseFilterEnabled;
      updateSet.noiseFilterEnabled = input.noiseFilterEnabled;
      hasChanges = true;
    }
    if (input.noiseFilterRules !== undefined) {
      insertValues.noiseFilterRules = input.noiseFilterRules;
      updateSet.noiseFilterRules = input.noiseFilterRules;
      hasChanges = true;
    }
    if (input.customFieldMappings !== undefined) {
      insertValues.customFieldMappings = input.customFieldMappings;
      updateSet.customFieldMappings = input.customFieldMappings;
      hasChanges = true;
    }

    if (!hasChanges) {
      throw new BadRequestException("At least one setting field must be provided");
    }

    const [saved] = await this.database.db
      .insert(organizationSettings)
      .values(insertValues)
      .onConflictDoUpdate({
        target: organizationSettings.organizationId,
        set: {
          ...updateSet,
          updatedAt: sql`NOW()`,
        },
      })
      .returning();

    if (!saved) {
      throw new Error(`Failed to persist settings for organization "${auth.organizationId}"`);
    }

    return saved;
  }
}
