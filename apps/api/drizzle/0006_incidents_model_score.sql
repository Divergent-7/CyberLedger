CREATE TYPE "public"."incident_flagged_by" AS ENUM('rules', 'model', 'both');--> statement-breakpoint
ALTER TABLE "incidents" ADD COLUMN "rule_score" smallint;--> statement-breakpoint
ALTER TABLE "incidents" ADD COLUMN "model_score" real;--> statement-breakpoint
ALTER TABLE "incidents" ADD COLUMN "flagged_by" "incident_flagged_by";