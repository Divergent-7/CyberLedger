import { BadRequestException } from "@nestjs/common";
import { z } from "zod";

export const UuidSchema = z.uuid("Expected a valid UUID");

export const ApiKeyNameSchema = z
  .string()
  .trim()
  .min(1, "API key name is required")
  .max(120, "API key name must be at most 120 characters");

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
