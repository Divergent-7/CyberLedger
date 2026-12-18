import { normalizeCidrInput } from "@cyberledger/contracts";
import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from "@nestjs/common";
import { and, desc, eq, sql } from "drizzle-orm";

import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { DatabaseService } from "../database/database.service.js";
import { type AllowlistRow, allowlists } from "../database/schema.js";

export { normalizeCidrInput };

const ALLOWLIST_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

function assertCanManageAllowlists(auth: VerifiedUserAuth): void {
  if (!ALLOWLIST_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException("Only organization owners and admins can manage allowlists");
  }
}

// Drizzle wraps Bun SQL's PostgresError as `cause`; the SQLSTATE is on `errno`
// (`code` is the generic "ERR_POSTGRES_SERVER_ERROR").
function isPgUniqueViolation(error: unknown): boolean {
  return (error as { cause?: { errno?: unknown } } | null)?.cause?.errno === "23505";
}

@Injectable()
export class AllowlistsService {
  constructor(private readonly database: DatabaseService) {}

  async create(auth: VerifiedUserAuth, cidr: string, label: string): Promise<AllowlistRow> {
    assertCanManageAllowlists(auth);

    try {
      const [inserted] = await this.database.db
        .insert(allowlists)
        .values({
          organizationId: auth.organizationId,
          cidr,
          label,
          createdBy: auth.userId,
        })
        .returning();

      if (!inserted) {
        throw new Error("Failed to insert allowlist entry");
      }

      return inserted;
    } catch (error) {
      if (isPgUniqueViolation(error)) {
        throw new ConflictException(`CIDR "${cidr}" is already allowlisted for this organization`);
      }
      throw error;
    }
  }

  async list(organizationId: string): Promise<AllowlistRow[]> {
    return this.database.db
      .select()
      .from(allowlists)
      .where(eq(allowlists.organizationId, organizationId))
      .orderBy(desc(allowlists.createdAt));
  }

  async remove(auth: VerifiedUserAuth, id: string): Promise<AllowlistRow> {
    assertCanManageAllowlists(auth);

    const [deleted] = await this.database.db
      .delete(allowlists)
      .where(and(eq(allowlists.id, id), eq(allowlists.organizationId, auth.organizationId)))
      .returning();

    if (!deleted) {
      throw new NotFoundException("Allowlist entry not found");
    }

    return deleted;
  }

  async findMatchingAllowlist(organizationId: string, ip: string): Promise<AllowlistRow | null> {
    const [match] = await this.database.db
      .select()
      .from(allowlists)
      .where(
        and(eq(allowlists.organizationId, organizationId), sql`${ip}::inet <<= ${allowlists.cidr}`),
      )
      .limit(1);

    return match ?? null;
  }
}
