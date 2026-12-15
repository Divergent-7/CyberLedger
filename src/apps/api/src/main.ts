import "reflect-metadata";

import helmet from "@fastify/helmet";
import { NestFactory } from "@nestjs/core";
import { FastifyAdapter, type NestFastifyApplication } from "@nestjs/platform-fastify";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import scalarFastifyApiReference from "@scalar/fastify-api-reference";
import { Logger } from "nestjs-pino";

import { AppModule } from "./app.module.js";
import { loadMonorepoEnv } from "./database/env.js";
import { INGEST_BODY_LIMIT_BYTES } from "./ingest/ingest.schema.js";

async function bootstrap() {
  loadMonorepoEnv();
  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter({ bodyLimit: INGEST_BODY_LIMIT_BYTES }),
    { bufferLogs: true },
  );
  const logger = app.get(Logger);
  app.useLogger(logger);

  await app.register(helmet, {
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: "cross-origin" },
  });

  app.enableCors({
    origin: true,
    credentials: true,
    methods: ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE", "OPTIONS"],
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "x-organization-id",
      "x-api-key",
      "X-Neon-Client-Info",
    ],
  });

  const openApiConfig = new DocumentBuilder()
    .setTitle("CyberLedger SIEM/SOAR API")
    .setDescription("Telemetry ingestion, correlation, incident triage, and SOAR control plane")
    .setVersion("0.1.0")
    .addBearerAuth({ type: "http", scheme: "bearer", bearerFormat: "JWT" }, "bearer")
    .addApiKey({ type: "apiKey", name: "x-api-key", in: "header" }, "api-key")
    .build();
  const openApiDocument = SwaggerModule.createDocument(app, openApiConfig);

  app
    .getHttpAdapter()
    .getInstance()
    .get("/api/openapi.json", () => openApiDocument);

  await app.register(scalarFastifyApiReference, {
    routePrefix: "/api/docs",
    configuration: {
      content: openApiDocument,
    },
  });

  app.enableShutdownHooks();

  const port = Number(process.env.PORT ?? 4000);
  const host = process.env.HOST ?? "0.0.0.0";
  await app.listen(port, host);
  logger.log(`CyberLedger API listening on http://${host}:${port}`, "Bootstrap");
}

void bootstrap();
