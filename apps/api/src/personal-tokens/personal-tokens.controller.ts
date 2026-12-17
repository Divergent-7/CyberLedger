import { type ApiWhoami, CreatePersonalTokenSchema } from "@cyberledger/contracts";
import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  UseGuards,
} from "@nestjs/common";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { OrgMembershipService } from "../auth/org-membership.service.js";
import { parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import {
  type CreatedPersonalTokenResponse,
  type PersonalTokenMetadata,
  PersonalTokensService,
} from "./personal-tokens.service.js";

@Controller("api/v1/personal-tokens")
@UseGuards(NeonAuthGuard)
export class PersonalTokensController {
  constructor(private readonly personalTokens: PersonalTokensService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  async create(
    @CurrentUser() auth: VerifiedUserAuth,
    @Body() body: unknown,
  ): Promise<CreatedPersonalTokenResponse> {
    const parsed = parseOrThrowBadRequest(CreatePersonalTokenSchema, body);
    return this.personalTokens.create(auth, {
      name: parsed.name,
      scope: parsed.scope,
      expiresInDays: parsed.expires_in_days ?? null,
    });
  }

  @Get()
  async list(@CurrentUser() auth: VerifiedUserAuth): Promise<{ tokens: PersonalTokenMetadata[] }> {
    return { tokens: await this.personalTokens.list(auth) };
  }

  @Delete(":id")
  async revoke(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("id") rawId: string,
  ): Promise<PersonalTokenMetadata> {
    const id = parseOrThrowBadRequest(UuidSchema, rawId);
    return this.personalTokens.revoke(auth, id);
  }
}

@Controller("api/v1/whoami")
@UseGuards(NeonAuthGuard)
export class WhoamiController {
  constructor(private readonly memberships: OrgMembershipService) {}

  @Get()
  async whoami(@CurrentUser() auth: VerifiedUserAuth): Promise<ApiWhoami> {
    const [email, organizations] = await Promise.all([
      auth.email === null ? this.memberships.findUserEmail(auth.userId) : auth.email,
      this.memberships.listUserOrganizations(auth.userId),
    ]);
    const credential = auth.credential ?? { kind: "session" };

    return {
      userId: auth.userId,
      email,
      organizationId: auth.organizationId,
      organizationName: organizations.find((org) => org.id === auth.organizationId)?.name ?? null,
      role: auth.role,
      credential:
        credential.kind === "session"
          ? credential
          : { ...credential, expiresAt: credential.expiresAt?.toISOString() ?? null },
    };
  }
}
