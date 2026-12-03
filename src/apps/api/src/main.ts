import "reflect-metadata";

import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { FastifyAdapter, type NestFastifyApplication } from "@nestjs/platform-fastify";

import { AppModule } from "./app.module.js";
import { loadMonorepoEnv } from "./database/env.js";
import { INGEST_BODY_LIMIT_BYTES } from "./ingest/ingest.schema.js";

async function bootstrap() {
  loadMonorepoEnv();
  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter({ bodyLimit: INGEST_BODY_LIMIT_BYTES }),
  );
  app.enableCors({
    origin: true,
    credentials: true,
    methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "x-organization-id", "x-api-key"],
  });
  app.enableShutdownHooks();

  const port = Number(process.env.PORT ?? 4000);
  const host = process.env.HOST ?? "0.0.0.0";
  await app.listen(port, host);
  Logger.log(`CyberLedger API listening on http://${host}:${port}`, "Bootstrap");
}

void bootstrap();
