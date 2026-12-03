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
import { z } from "zod";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { ApiKeyNameSchema, parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import type { ApiKeyMetadata } from "./api-keys.repository.js";
import { ApiKeysService, type CreatedApiKeyResponse } from "./api-keys.service.js";

const CreateApiKeySchema = z.object({
  name: ApiKeyNameSchema,
});

@Controller("api/v1/api-keys")
@UseGuards(NeonAuthGuard)
export class ApiKeysController {
  constructor(private readonly apiKeysService: ApiKeysService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  create(
    @CurrentUser() auth: VerifiedUserAuth,
    @Body() body: unknown,
  ): Promise<CreatedApiKeyResponse> {
    const { name } = parseOrThrowBadRequest(CreateApiKeySchema, body);
    return this.apiKeysService.create(auth, name);
  }

  @Get()
  async list(@CurrentUser() auth: VerifiedUserAuth): Promise<{ keys: ApiKeyMetadata[] }> {
    const keys = await this.apiKeysService.list(auth.organizationId);
    return { keys };
  }

  @Delete(":id")
  revoke(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("id") rawId: string,
  ): Promise<ApiKeyMetadata> {
    const id = parseOrThrowBadRequest(UuidSchema, rawId);
    return this.apiKeysService.revoke(auth, id);
  }
}
