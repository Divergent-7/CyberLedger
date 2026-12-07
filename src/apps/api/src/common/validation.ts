import { ApiKeyNameSchema, IpSchema, normalizeCidrInput, UuidSchema } from "@cyberledger/contracts";
import { BadRequestException } from "@nestjs/common";
import type { z } from "zod";

export { ApiKeyNameSchema, IpSchema, normalizeCidrInput, UuidSchema };

export function parseOrThrowBadRequest<T>(schema: z.ZodType<T>, data: unknown): T {
  const result = schema.safeParse(data);
  if (!result.success) {
    throw new BadRequestException({
      message: "Validation failed",
      issues: result.error.issues.map((issue) => ({
        path: issue.path.join("."),
        message: issue.message,
      })),
    });
  }
  return result.data;
}
