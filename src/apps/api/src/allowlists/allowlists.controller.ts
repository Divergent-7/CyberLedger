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
import { parseOrThrowBadRequest, UuidSchema } from "../common/validation.js";
import type { AllowlistRow } from "../database/schema.js";
import { AllowlistsService, normalizeCidrInput } from "./allowlists.service.js";

const CreateAllowlistSchema = z.object({
  cidr: z
    .string()
    .trim()
    .transform((value) => normalizeCidrInput(value))
    .refine((value): value is string => value !== null, "Expected a valid IPv4/IPv6 IP or CIDR"),
  label: z
    .string()
    .trim()
    .min(1, "Label is required")
    .max(120, "Label must be at most 120 characters"),
});

@Controller("api/v1/allowlists")
@UseGuards(NeonAuthGuard)
export class AllowlistsController {
  constructor(private readonly allowlistsService: AllowlistsService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  async create(
    @CurrentUser() auth: VerifiedUserAuth,
    @Body() body: unknown,
  ): Promise<AllowlistRow> {
    const { cidr, label } = parseOrThrowBadRequest(CreateAllowlistSchema, body);
    return this.allowlistsService.create(auth, cidr, label);
  }

  @Get()
  async list(@CurrentUser() auth: VerifiedUserAuth): Promise<{ allowlists: AllowlistRow[] }> {
    const items = await this.allowlistsService.list(auth.organizationId);
    return { allowlists: items };
  }

  @Delete(":id")
  async remove(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("id") rawId: string,
  ): Promise<AllowlistRow> {
    const id = parseOrThrowBadRequest(UuidSchema, rawId);
    return this.allowlistsService.remove(auth, id);
  }
}
