import { Injectable } from "@nestjs/common";
import { sql } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import type { OrgRole } from "./auth.types.js";

export interface OrgMembership {
  readonly organizationId: string;
  readonly role: OrgRole;
}

export interface OrgMembershipLookup {
  findMembership(userId: string, organizationId: string): Promise<OrgMembership | null>;
  listMemberships(userId: string): Promise<OrgMembership[]>;
}

interface MembershipRow extends Record<string, unknown> {
  organization_id: string;
  role: string;
}

@Injectable()
export class OrgMembershipService implements OrgMembershipLookup {
  constructor(private readonly database: DatabaseService) {}

  async findMembership(userId: string, organizationId: string): Promise<OrgMembership | null> {
    const result = await this.database.db.execute<MembershipRow>(
      sql`SELECT "organizationId" AS organization_id, role FROM neon_auth.member WHERE "userId" = ${userId} AND "organizationId" = ${organizationId} LIMIT 1`,
    );
    const row = result.rows[0];
    if (!row) {
      return null;
    }

    return {
      organizationId: row.organization_id,
      role: row.role,
    };
  }

  async listMemberships(userId: string): Promise<OrgMembership[]> {
    const result = await this.database.db.execute<MembershipRow>(
      sql`SELECT "organizationId" AS organization_id, role FROM neon_auth.member WHERE "userId" = ${userId}`,
    );

    return result.rows.map((row) => ({
      organizationId: row.organization_id,
      role: row.role,
    }));
  }
}
