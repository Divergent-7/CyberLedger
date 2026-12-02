CREATE TYPE "public"."host_status" AS ENUM('online', 'offline');--> statement-breakpoint
CREATE TYPE "public"."log_source_layer" AS ENUM('firewall', 'nginx', 'custom_app', 'linux_auth');--> statement-breakpoint
CREATE TABLE "api_keys" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"organization_id" uuid NOT NULL,
	"name" text NOT NULL,
	"key_prefix" varchar(16) NOT NULL,
	"key_hash" char(64) NOT NULL,
	"last_used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "api_keys_key_hash_unique" UNIQUE("key_hash")
);
--> statement-breakpoint
CREATE TABLE "hosts" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"organization_id" uuid NOT NULL,
	"host_key" text NOT NULL,
	"hostname" text NOT NULL,
	"ip_address" "inet",
	"os_info" text,
	"agent_version" text,
	"status" "host_status" DEFAULT 'offline' NOT NULL,
	"last_log_at" timestamp with time zone,
	"last_seen_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "hosts_org_host_key_unique" UNIQUE("organization_id","host_key")
);
--> statement-breakpoint
CREATE TABLE "normalized_logs" (
	"id" uuid PRIMARY KEY DEFAULT uuidv7() NOT NULL,
	"organization_id" uuid NOT NULL,
	"host_id" uuid,
	"incident_id" uuid,
	"timestamp" timestamp with time zone NOT NULL,
	"ingested_at" timestamp with time zone DEFAULT now() NOT NULL,
	"source_layer" "log_source_layer" NOT NULL,
	"service_name" text,
	"src_ip" "inet",
	"src_port" integer,
	"dst_ip" "inet",
	"dst_port" integer,
	"username" text,
	"http_method" text,
	"endpoint" text,
	"status_code" smallint,
	"action" text,
	"outcome" text,
	"severity_initial" text,
	"raw_message" text,
	"raw_data" jsonb
);
--> statement-breakpoint
CREATE TABLE "organization_settings" (
	"organization_id" uuid PRIMARY KEY NOT NULL,
	"auto_block_enabled" boolean DEFAULT true NOT NULL,
	"auto_block_threshold" smallint DEFAULT 90 NOT NULL,
	"default_block_duration_min" integer DEFAULT 60 NOT NULL,
	"custom_field_mappings" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"noise_filter_enabled" boolean DEFAULT true NOT NULL,
	"noise_filter_rules" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "normalized_logs" ADD CONSTRAINT "normalized_logs_host_id_hosts_id_fk" FOREIGN KEY ("host_id") REFERENCES "public"."hosts"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "api_keys_org_idx" ON "api_keys" USING btree ("organization_id");--> statement-breakpoint
CREATE INDEX "hosts_org_status_idx" ON "hosts" USING btree ("organization_id","status");--> statement-breakpoint
CREATE INDEX "normalized_logs_org_ts_idx" ON "normalized_logs" USING btree ("organization_id","timestamp" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "normalized_logs_org_src_ip_ts_idx" ON "normalized_logs" USING btree ("organization_id","src_ip","timestamp" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "normalized_logs_incident_idx" ON "normalized_logs" USING btree ("incident_id") WHERE "normalized_logs"."incident_id" IS NOT NULL;