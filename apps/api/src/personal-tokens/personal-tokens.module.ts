import { Module } from "@nestjs/common";

import { AuthModule } from "../auth/auth.module.js";
import { PersonalTokensController, WhoamiController } from "./personal-tokens.controller.js";

/** PersonalTokensService itself is provided by AuthModule because NeonAuthGuard depends on it. */
@Module({
  imports: [AuthModule],
  controllers: [PersonalTokensController, WhoamiController],
})
export class PersonalTokensModule {}
