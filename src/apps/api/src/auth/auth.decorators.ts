import { createParamDecorator, type ExecutionContext, UnauthorizedException } from "@nestjs/common";

import type { AuthenticatedRequest, VerifiedApiKeyAuth, VerifiedUserAuth } from "./auth.types.js";

export const CurrentUser = createParamDecorator(
  (_data: unknown, context: ExecutionContext): VerifiedUserAuth => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    if (!request.cyberledgerUser) {
      throw new UnauthorizedException("User authentication context missing");
    }
    return request.cyberledgerUser;
  },
);

export const CurrentApiKey = createParamDecorator(
  (_data: unknown, context: ExecutionContext): VerifiedApiKeyAuth => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    if (!request.cyberledgerApiKey) {
      throw new UnauthorizedException("API key authentication context missing");
    }
    return request.cyberledgerApiKey;
  },
);
