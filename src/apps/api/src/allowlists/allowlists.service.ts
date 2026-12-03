import { isIP } from "node:net";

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

const ALLOWLIST_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

function assertCanManageAllowlists(auth: VerifiedUserAuth): void {
  if (!ALLOWLIST_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException("Only organization owners and admins can manage allowlists");
  }
}

export function normalizeCidrInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }

  const slashIndex = trimmed.indexOf("/");
  if (slashIndex === -1) {
    const family = isIP(trimmed);
    if (family === 4) {
      return `${trimmed}/32`;
    }
    if (family === 6) {
      return `${trimmed}/128`;
    }
    return null;
  }

  if (trimmed.indexOf("/", slashIndex + 1) !== -1) {
    return null;
  }

  const address = trimmed.slice(0, slashIndex);
  const prefixRaw = trimmed.slice(slashIndex + 1);
  if (!/^\d{1,3}$/.test(prefixRaw)) {
    return null;
  }

  const family = isIP(address);
  if (family === 0) {
    return null;
  }

  const prefix = Number.parseInt(prefixRaw, 10);
  const maxPrefix = family === 4 ? 32 : 128;
  if (prefix < 0 || prefix > maxPrefix) {
    return null;
  }

  return `${address}/${prefix}`;
}

function isPgUniqueViolation(error: unknown): boolean {
  if (!error || typeof error !== "object") {
    return false;
  }
  const err = error as { code?: unknown; cause?: { code?: unknown } };
  return err.code === "23505" || err.cause?.code === "23505";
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
