import type { FastifyServerOptions } from "fastify";

import { INGEST_BODY_LIMIT_BYTES } from "./ingest/ingest.schema.js";

const RAILWAY_PROXY_HOPS = 2;

export const fastifyOptions: FastifyServerOptions = {
  bodyLimit: INGEST_BODY_LIMIT_BYTES,
  // Railway's internal proxy connects to us and its edge appends itself to X-Forwarded-For
  // ("<client>, <edge>"). Trusting exactly those two hops makes req.ip, which ThrottlerGuard
  // keys on, the real client; entries a client prepends stay untrusted. Fastify 5 no longer
  // accepts a numeric hop count, so the count lives in this function.
  trustProxy: (_address, hop) => hop < RAILWAY_PROXY_HOPS,
};
