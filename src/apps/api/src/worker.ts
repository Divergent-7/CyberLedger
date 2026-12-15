import "reflect-metadata";

import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";

import { loadMonorepoEnv } from "./database/env.js";
import { WorkerModule } from "./worker.module.js";

async function bootstrap() {
  loadMonorepoEnv();
  const app = await NestFactory.createApplicationContext(WorkerModule);
  app.enableShutdownHooks();
  Logger.log("CyberLedger BullMQ worker booted", "WorkerBootstrap");
}

void bootstrap();
