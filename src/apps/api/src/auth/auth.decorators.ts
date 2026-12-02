import { createParamDecorator, type ExecutionContext, UnauthorizedException } from "@nestjs/common";

import {
  type AuthenticatedRequest,
  getAttachedApiKeyAuth,
  getAttachedUserAuth,
  type VerifiedApiKeyAuth,
  type VerifiedUserAuth,
} from "./auth.types.js";

export const CurrentUser = createParamDecorator(
  (_data: unknown, context: ExecutionContext): VerifiedUserAuth => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const auth = getAttachedUserAuth(request);
    if (!auth) {
      throw new UnauthorizedException("User authentication context missing");
    }
    return auth;
  },
);

export const CurrentApiKey = createParamDecorator(
  (_data: unknown, context: ExecutionContext): VerifiedApiKeyAuth => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const auth = getAttachedApiKeyAuth(request);
    if (!auth) {
      throw new UnauthorizedException("API key authentication context missing");
    }
    return auth;
  },
);
