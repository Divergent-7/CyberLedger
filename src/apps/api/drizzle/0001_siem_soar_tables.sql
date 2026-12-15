CREATE TYPE "public"."incident_severity" AS ENUM('low', 'medium', 'high', 'critical');--> statement-breakpoint
CREATE TYPE "public"."incident_status" AS ENUM('open', 'mitigated', 'resolved', 'false_positive');--> statement-breakpoint
CREATE TYPE "public"."mitigation_action" AS ENUM('block', 'unblock');--> statement-breakpoint
CREATE TYPE "public"."mitigation_delivery_status" AS ENUM('pending', 'applied', 'failed');--> statement-breakpoint
CREATE TYPE "public"."mitigation_trigger_source" AS ENUM('auto_soar', 'manual_operator', 'auto_expiry');--> statement-breakpoint
CREATE TABLE "allowlists" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"organization_id" uuid NOT NULL,
	"cidr" "cidr" NOT NULL,
	"label" text NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "allowlists_org_cidr_unique" UNIQUE("organization_id","cidr")
);
--> statement-breakpoint
CREATE TABLE "incidents" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"organization_id" uuid NOT NULL,
	"attacker_ip" "inet" NOT NULL,
	"status" "incident_status" DEFAULT 'open' NOT NULL,
	"risk_score" smallint NOT NULL,
	"severity" "incident_severity" NOT NULL,
	"layers_touched" text[] DEFAULT ARRAY[]::text[] NOT NULL,
	"mitre_tactics" text[] DEFAULT ARRAY[]::text[] NOT NULL,
	"mitre_techniques" text[] DEFAULT ARRAY[]::text[] NOT NULL,
	"title" text NOT NULL,
	"ai_storyline" text,
	"remediation_steps" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"timeline_digest" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"event_count" integer DEFAULT 0 NOT NULL,
	"first_seen_at" timestamp with time zone NOT NULL,
	"last_seen_at" timestamp with time zone NOT NULL,
	"resolved_at" timestamp with time zone,
	"resolved_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "mitigation_deliveries" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"mitigation_id" uuid NOT NULL,
	"host_id" uuid NOT NULL,
	"status" "mitigation_delivery_status" DEFAULT 'pending' NOT NULL,
	"error_message" text,
	"applied_at" timestamp with time zone,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "mitigation_deliveries_mitigation_host_unique" UNIQUE("mitigation_id","host_id")
);
--> statement-breakpoint
CREATE TABLE "mitigations" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"organization_id" uuid NOT NULL,
	"incident_id" uuid,
	"target_ip" "inet" NOT NULL,
	"action" "mitigation_action" NOT NULL,
	"trigger_source" "mitigation_trigger_source" NOT NULL,
	"duration_minutes" integer,
	"expires_at" timestamp with time zone,
	"triggered_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "mitigation_deliveries" ADD CONSTRAINT "mitigation_deliveries_mitigation_id_mitigations_id_fk" FOREIGN KEY ("mitigation_id") REFERENCES "public"."mitigations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mitigation_deliveries" ADD CONSTRAINT "mitigation_deliveries_host_id_hosts_id_fk" FOREIGN KEY ("host_id") REFERENCES "public"."hosts"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mitigations" ADD CONSTRAINT "mitigations_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "incidents_org_status_risk_idx" ON "incidents" USING btree ("organization_id","status","risk_score" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "incidents_org_attacker_status_idx" ON "incidents" USING btree ("organization_id","attacker_ip","status");--> statement-breakpoint
CREATE INDEX "mitigation_deliveries_host_status_idx" ON "mitigation_deliveries" USING btree ("host_id","status");--> statement-breakpoint
CREATE INDEX "mitigations_org_target_created_idx" ON "mitigations" USING btree ("organization_id","target_ip","created_at" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "mitigations_org_expires_idx" ON "mitigations" USING btree ("organization_id","expires_at");--> statement-breakpoint
ALTER TABLE "normalized_logs" ADD CONSTRAINT "normalized_logs_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE set null ON UPDATE no action;