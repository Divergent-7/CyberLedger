import type { PersonalTokenScope } from "@cyberledger/contracts";
import { Injectable, NotFoundException } from "@nestjs/common";
import { and, desc, eq, gt, isNull, or, sql } from "drizzle-orm";

import {
  generatePersonalToken,
  type PersonalTokenHash,
  type RawPersonalToken,
} from "../auth/api-key.crypto.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { DatabaseService } from "../database/database.service.js";
import { type PersonalAccessTokenRow, personalAccessTokens } from "../database/schema.js";

export type PersonalTokenMetadata = Omit<PersonalAccessTokenRow, "tokenHash">;

export type CreatedPersonalTokenResponse = PersonalTokenMetadata & {
  readonly token: RawPersonalToken;
};

export interface CreatePersonalTokenInput {
  readonly name: string;
  readonly scope: PersonalTokenScope;
  readonly expiresInDays: number | null;
}

export type ActivePersonalToken = Pick<
  PersonalAccessTokenRow,
  "id" | "userId" | "organizationId" | "scope" | "expiresAt"
>;

const DAY_MS = 86_400_000;

const SAFE_TOKEN_COLUMNS = {
  id: personalAccessTokens.id,
  userId: personalAccessTokens.userId,
  organizationId: personalAccessTokens.organizationId,
  name: personalAccessTokens.name,
  scope: personalAccessTokens.scope,
  tokenPrefix: personalAccessTokens.tokenPrefix,
  lastUsedAt: personalAccessTokens.lastUsedAt,
  expiresAt: personalAccessTokens.expiresAt,
  revokedAt: personalAccessTokens.revokedAt,
  createdAt: personalAccessTokens.createdAt,
};

/**
 * A token minted while authenticated with another personal token may not outlive it,
 * so an expiring token cannot be laundered into a non-expiring one.
 */
export function resolveTokenExpiry(
  auth: VerifiedUserAuth,
  expiresInDays: number | null,
  nowMs: number = Date.now(),
): Date | null {
  const requested = expiresInDays === null ? null : new Date(nowMs + expiresInDays * DAY_MS);
  const parentExpiry =
    auth.credential?.kind === "personal_token" ? auth.credential.expiresAt : null;
  if (parentExpiry === null) {
    return requested;
  }
  if (requested === null || requested.getTime() > parentExpiry.getTime()) {
    return parentExpiry;
  }
  return requested;
}

/** Owns the personal_access_tokens table. Tokens are scoped to their creator in one organization. */
@Injectable()
export class PersonalTokensService {
  constructor(private readonly database: DatabaseService) {}

  async create(
    auth: VerifiedUserAuth,
    input: CreatePersonalTokenInput,
  ): Promise<CreatedPersonalTokenResponse> {
    const generated = generatePersonalToken();
    const [inserted] = await this.database.db
      .insert(personalAccessTokens)
      .values({
        userId: auth.userId,
        organizationId: auth.organizationId,
        name: input.name,
        scope: input.scope,
        tokenPrefix: generated.tokenPrefix,
        tokenHash: generated.tokenHash,
        expiresAt: resolveTokenExpiry(auth, input.expiresInDays),
      })
      .returning(SAFE_TOKEN_COLUMNS);

    if (!inserted) {
      throw new Error("Failed to insert personal access token");
    }

    return { ...inserted, token: generated.rawToken };
  }

  async list(auth: VerifiedUserAuth): Promise<PersonalTokenMetadata[]> {
    return this.database.db
      .select(SAFE_TOKEN_COLUMNS)
      .from(personalAccessTokens)
      .where(
        and(
          eq(personalAccessTokens.userId, auth.userId),
          eq(personalAccessTokens.organizationId, auth.organizationId),
        ),
      )
      .orderBy(desc(personalAccessTokens.createdAt));
  }

  async revoke(auth: VerifiedUserAuth, id: string): Promise<PersonalTokenMetadata> {
    const [row] = await this.database.db
      .update(personalAccessTokens)
      .set({ revokedAt: sql`COALESCE(${personalAccessTokens.revokedAt}, NOW())` })
      .where(
        and(
          eq(personalAccessTokens.id, id),
          eq(personalAccessTokens.userId, auth.userId),
          eq(personalAccessTokens.organizationId, auth.organizationId),
        ),
      )
      .returning(SAFE_TOKEN_COLUMNS);

    if (!row) {
      throw new NotFoundException("Personal access token not found");
    }
    return row;
  }

  /**
   * Resolves an active (unrevoked, unexpired) token by hash and stamps last_used_at in the same
   * statement, so revocation takes effect on the very next request.
   */
  async authenticate(tokenHash: PersonalTokenHash): Promise<ActivePersonalToken | null> {
    const [row] = await this.database.db
      .update(personalAccessTokens)
      .set({ lastUsedAt: sql`NOW()` })
      .where(
        and(
          eq(personalAccessTokens.tokenHash, tokenHash),
          isNull(personalAccessTokens.revokedAt),
          or(
            isNull(personalAccessTokens.expiresAt),
            gt(personalAccessTokens.expiresAt, sql`NOW()`),
          ),
        ),
      )
      .returning({
        id: personalAccessTokens.id,
        userId: personalAccessTokens.userId,
        organizationId: personalAccessTokens.organizationId,
        scope: personalAccessTokens.scope,
        expiresAt: personalAccessTokens.expiresAt,
      });

    return row ?? null;
  }
}
