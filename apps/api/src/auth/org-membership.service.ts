import type { UserOrganization } from "@cyberledger/contracts";
import { Injectable } from "@nestjs/common";
import { sql } from "drizzle-orm";

import { DatabaseService } from "../database/database.service.js";
import type { OrgRole } from "./auth.types.js";

export interface OrgMembership {
  readonly organizationId: string;
  readonly role: OrgRole;
}

interface MembershipRow extends Record<string, unknown> {
  organization_id: string;
  role: string;
}

interface OrganizationRow extends Record<string, unknown> {
  id: string;
  name: string;
  slug: string;
  role: string;
}

@Injectable()
export class OrgMembershipService {
  constructor(private readonly database: DatabaseService) {}

  async findMembership(userId: string, organizationId: string): Promise<OrgMembership | null> {
    const result = await this.database.db.execute<MembershipRow>(
      sql`SELECT "organizationId" AS organization_id, role FROM neon_auth.member WHERE "userId" = ${userId} AND "organizationId" = ${organizationId} LIMIT 1`,
    );
    const row = result[0];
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
      sql`SELECT "organizationId" AS organization_id, role FROM neon_auth.member WHERE "userId" = ${userId} LIMIT 2`,
    );

    return result.map((row) => ({
      organizationId: row.organization_id,
      role: row.role,
    }));
  }

  async listUserOrganizations(userId: string): Promise<UserOrganization[]> {
    const result = await this.database.db.execute<OrganizationRow>(
      sql`SELECT o.id, o.name, o.slug, m.role
          FROM neon_auth.member m
          INNER JOIN neon_auth.organization o ON o.id = m."organizationId"
          WHERE m."userId" = ${userId}
          ORDER BY o."createdAt" ASC`,
    );

    return result.map((row) => ({
      id: row.id,
      name: row.name,
      slug: row.slug,
      role: row.role,
    }));
  }

  async findUserEmail(userId: string): Promise<string | null> {
    const result = await this.database.db.execute<{ email: string | null }>(
      sql`SELECT email FROM neon_auth."user" WHERE id = ${userId} LIMIT 1`,
    );
    return result[0]?.email ?? null;
  }

  async deleteUser(userId: string): Promise<void> {
    await this.database.db.execute(sql`DELETE FROM neon_auth."user" WHERE id = ${userId}`);
  }
}
