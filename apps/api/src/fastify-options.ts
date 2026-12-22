import type { FastifyServerOptions } from "fastify";

import { INGEST_BODY_LIMIT_BYTES } from "./ingest/ingest.schema.js";

export const fastifyOptions: FastifyServerOptions = {
  bodyLimit: INGEST_BODY_LIMIT_BYTES,
};
