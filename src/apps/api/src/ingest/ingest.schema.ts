import { isIP } from "node:net";

import { z } from "zod";

import { logSourceLayerEnum } from "../database/schema.js";

export const MAX_INGEST_BATCH_SIZE = 500;
export const MAX_RAW_MESSAGE_LENGTH = 16_384;
export const INGEST_BODY_LIMIT_BYTES = 1_048_576;

export type LogSourceLayer = (typeof logSourceLayerEnum.enumValues)[number];

export const LogSourceLayerSchema = z.enum(logSourceLayerEnum.enumValues);

const OptionalTrimmedString = (maxLength: number) =>
  z.string().trim().min(1).max(maxLength).optional();

const OptionalIpSchema = z
  .string()
  .trim()
  .refine((value) => isIP(value) !== 0, "Expected a valid IPv4 or IPv6 address")
  .optional();

const TimestampValueSchema = z.union([z.string().trim().min(1).max(64), z.number().finite()]);

const RawEventObjectSchema = z
  .object({
    source_layer: LogSourceLayerSchema.optional(),
    service_name: OptionalTrimmedString(120),
    timestamp: TimestampValueSchema.optional(),
    "@timestamp": TimestampValueSchema.optional(),
    time_iso8601: TimestampValueSchema.optional(),
    time: TimestampValueSchema.optional(),
    ts: TimestampValueSchema.optional(),
    TimeCreated: TimestampValueSchema.optional(),
    message: z.string().max(MAX_RAW_MESSAGE_LENGTH).optional(),
    Message: z.string().max(MAX_RAW_MESSAGE_LENGTH).optional(),
    log: z.string().max(MAX_RAW_MESSAGE_LENGTH).optional(),
    msg: z.string().max(MAX_RAW_MESSAGE_LENGTH).optional(),
  })
  .catchall(z.unknown());

const RawEventItemSchema = z.union([
  z.string().min(1).max(MAX_RAW_MESSAGE_LENGTH),
  RawEventObjectSchema,
]);

export interface QueuedIngestEvent {
  readonly sourceLayer: LogSourceLayer;
  readonly serviceName: string | null;
  readonly timestamp: string | number | null;
  readonly message: string | null;
  readonly rawData: Record<string, unknown> | null;
}

export interface ParsedIngestBatch {
  readonly hostKey: string;
  readonly hostname: string;
  readonly hostIp: string | null;
  readonly osInfo: string | null;
  readonly agentVersion: string | null;
  readonly events: readonly QueuedIngestEvent[];
}

export interface IngestBatchJobData extends ParsedIngestBatch {
  readonly organizationId: string;
  readonly apiKeyId: string;
  readonly receivedAt: string;
}

export interface IngestAcceptedResponse {
  readonly status: "accepted";
  readonly job_id: string;
  readonly accepted: number;
  readonly received_at: string;
}

export const IngestBatchSchema: z.ZodType<ParsedIngestBatch> = z
  .object({
    hostname: z.string().trim().min(1, "hostname is required").max(255),
    host_key: OptionalTrimmedString(128),
    host_ip: OptionalIpSchema,
    os_info: OptionalTrimmedString(255),
    agent_version: OptionalTrimmedString(64),
    source_layer: LogSourceLayerSchema.optional(),
    service_name: OptionalTrimmedString(120),
    events: z
      .array(RawEventItemSchema)
      .min(1, "events must contain at least 1 event")
      .max(MAX_INGEST_BATCH_SIZE, `events must contain at most ${MAX_INGEST_BATCH_SIZE} events`),
  })
  .superRefine((batch, ctx) => {
    for (let index = 0; index < batch.events.length; index += 1) {
      const event = batch.events[index];
      const eventLayer = typeof event === "string" ? undefined : event?.source_layer;
      if (!eventLayer && !batch.source_layer) {
        ctx.addIssue({
          code: "custom",
          path: ["events", index, "source_layer"],
          message: "source_layer is required on each event when not provided at batch level",
        });
      }
    }
  })
  .transform((batch): ParsedIngestBatch => {
    const events: QueuedIngestEvent[] = batch.events.map((event) => {
      if (typeof event === "string") {
        return {
          sourceLayer: batch.source_layer as LogSourceLayer,
          serviceName: batch.service_name ?? null,
          timestamp: null,
          message: event,
          rawData: null,
        };
      }

      const sourceLayer = (event.source_layer ?? batch.source_layer) as LogSourceLayer;
      const serviceName = event.service_name ?? batch.service_name ?? null;
      const timestamp =
        event.timestamp ??
        event["@timestamp"] ??
        event.time_iso8601 ??
        event.time ??
        event.ts ??
        event.TimeCreated ??
        null;
      const message = event.message ?? event.Message ?? event.log ?? event.msg ?? null;

      return {
        sourceLayer,
        serviceName,
        timestamp,
        message,
        rawData: event,
      };
    });

    return {
      hostKey: batch.host_key ?? batch.hostname.toLowerCase(),
      hostname: batch.hostname,
      hostIp: batch.host_ip ?? null,
      osInfo: batch.os_info ?? null,
      agentVersion: batch.agent_version ?? null,
      events,
    };
  });
