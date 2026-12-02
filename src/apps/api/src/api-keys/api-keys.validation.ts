import { BadRequestException } from "@nestjs/common";
import { z } from "zod";

export const CreateApiKeySchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "API key name is required")
    .max(120, "API key name must be at most 120 characters"),
});

export const UuidSchema = z.string().uuid("Expected a valid UUID");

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
