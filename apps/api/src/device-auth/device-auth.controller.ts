import { DeviceAuthClientSchema } from "@cyberledger/contracts";
import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  UseGuards,
} from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import { z } from "zod";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest } from "../common/validation.js";
import {
  type DeviceAuthApproveResponse,
  type DeviceAuthDenyResponse,
  type DeviceAuthPollResponse,
  DeviceAuthService,
  type DeviceAuthStartResponse,
  type DeviceAuthStatusResponse,
} from "./device-auth.service.js";

const StartDeviceAuthSchema = z.object({
  client: DeviceAuthClientSchema.default("agent"),
  hostname: z.string().trim().min(1).max(120),
  os_info: z.string().trim().max(240).optional(),
});

const PollDeviceAuthSchema = z.object({
  device_code: z.string().trim().min(16).max(128),
});

@Controller("api/v1/device-auth")
export class DeviceAuthController {
  constructor(private readonly deviceAuthService: DeviceAuthService) {}

  @Post("start")
  @Throttle({ default: { limit: 10, ttl: 60_000 } })
  @HttpCode(HttpStatus.CREATED)
  async start(@Body() body: unknown): Promise<DeviceAuthStartResponse> {
    const parsed = parseOrThrowBadRequest(StartDeviceAuthSchema, body);
    const osInfo = parsed.os_info && parsed.os_info.length > 0 ? parsed.os_info : null;
    return this.deviceAuthService.start({
      client: parsed.client,
      hostname: parsed.hostname,
      osInfo,
    });
  }

  @Post("poll")
  @Throttle({ default: { limit: 40, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  async poll(@Body() body: unknown): Promise<DeviceAuthPollResponse> {
    const { device_code } = parseOrThrowBadRequest(PollDeviceAuthSchema, body);
    return this.deviceAuthService.poll(device_code);
  }

  @Get(":userCode")
  @UseGuards(NeonAuthGuard)
  @HttpCode(HttpStatus.OK)
  async getStatus(@Param("userCode") userCode: string): Promise<DeviceAuthStatusResponse> {
    return this.deviceAuthService.getStatusByUserCode(userCode);
  }

  @Post(":userCode/approve")
  @UseGuards(NeonAuthGuard)
  @HttpCode(HttpStatus.OK)
  async approve(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("userCode") userCode: string,
  ): Promise<DeviceAuthApproveResponse> {
    return this.deviceAuthService.approve(auth, userCode);
  }

  @Post(":userCode/deny")
  @UseGuards(NeonAuthGuard)
  @HttpCode(HttpStatus.OK)
  async deny(
    @CurrentUser() auth: VerifiedUserAuth,
    @Param("userCode") userCode: string,
  ): Promise<DeviceAuthDenyResponse> {
    return this.deviceAuthService.deny(auth, userCode);
  }
}
