import { Readable } from "node:stream";

import {
  LAB_TRAINING_MAX_RANGE_DAYS,
  type LabTrainingLine,
  LabTrainingRowsQuerySchema,
} from "@cyberledger/contracts";
import {
  BadRequestException,
  Controller,
  Get,
  Query,
  StreamableFile,
  UseGuards,
} from "@nestjs/common";

import { CurrentUser } from "../auth/auth.decorators.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { NeonAuthGuard } from "../auth/neon-auth.guard.js";
import { parseOrThrowBadRequest } from "../common/validation.js";
import { LabTrainingService } from "./lab-training.service.js";

const DAY_MS = 86_400_000;

/** Joins consecutive lines into chunks of up to ~64 KiB, so a large table is few writes. */
async function* ndjson(lines: AsyncIterable<LabTrainingLine>): AsyncGenerator<string> {
  let chunk = "";
  for await (const line of lines) {
    chunk += `${JSON.stringify(line)}\n`;
    if (chunk.length >= 65_536 || line.type !== "row") {
      yield chunk;
      chunk = "";
    }
  }
  if (chunk) {
    yield chunk;
  }
}

@Controller("api/v1/lab")
@UseGuards(NeonAuthGuard)
export class LabController {
  constructor(private readonly labTraining: LabTrainingService) {}

  /**
   * The training table for the caller's organization as NDJSON (`LabTrainingLine` per line):
   * per-IP profile snapshots replayed from stored logs with the production profile code.
   * Read-only, so read-scoped personal tokens may call it.
   */
  @Get("training-rows")
  trainingRows(@CurrentUser() auth: VerifiedUserAuth, @Query() query: unknown): StreamableFile {
    const parsed = parseOrThrowBadRequest(LabTrainingRowsQuerySchema, query);
    const until = parsed.until ?? new Date().toISOString();
    const spanMs = Date.parse(until) - Date.parse(parsed.since);
    if (spanMs <= 0) {
      throw new BadRequestException("'since' must be earlier than 'until'");
    }
    if (spanMs > LAB_TRAINING_MAX_RANGE_DAYS * DAY_MS) {
      throw new BadRequestException(
        `The range may span at most ${LAB_TRAINING_MAX_RANGE_DAYS} days; split it into smaller ranges`,
      );
    }
    const lines = this.labTraining.streamTrainingRows(auth.organizationId, {
      since: parsed.since,
      until,
    });
    return new StreamableFile(Readable.from(ndjson(lines)), {
      type: "application/x-ndjson; charset=utf-8",
    });
  }
}
