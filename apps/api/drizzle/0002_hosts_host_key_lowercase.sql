WITH ranked AS (
	SELECT
		"id",
		FIRST_VALUE("id") OVER (
			PARTITION BY "organization_id", lower("host_key")
			ORDER BY ("host_key" = lower("host_key")) DESC, "last_seen_at" DESC NULLS LAST, "last_log_at" DESC NULLS LAST, "created_at" ASC, "id" ASC
		) AS "winner_id"
	FROM "hosts"
),
dups AS (
	SELECT "id" AS "loser_id", "winner_id"
	FROM ranked
	WHERE "id" <> "winner_id"
)
UPDATE "normalized_logs" AS nl
SET "host_id" = dups."winner_id"
FROM dups
WHERE nl."host_id" = dups."loser_id";--> statement-breakpoint
WITH ranked AS (
	SELECT
		"id",
		FIRST_VALUE("id") OVER (
			PARTITION BY "organization_id", lower("host_key")
			ORDER BY ("host_key" = lower("host_key")) DESC, "last_seen_at" DESC NULLS LAST, "last_log_at" DESC NULLS LAST, "created_at" ASC, "id" ASC
		) AS "winner_id"
	FROM "hosts"
),
dups AS (
	SELECT "id" AS "loser_id", "winner_id"
	FROM ranked
	WHERE "id" <> "winner_id"
)
INSERT INTO "mitigation_deliveries" ("mitigation_id", "host_id", "status", "error_message", "applied_at", "updated_at")
SELECT md."mitigation_id", dups."winner_id", md."status", md."error_message", md."applied_at", md."updated_at"
FROM "mitigation_deliveries" AS md
INNER JOIN dups ON md."host_id" = dups."loser_id"
ON CONFLICT ("mitigation_id", "host_id") DO NOTHING;--> statement-breakpoint
WITH ranked AS (
	SELECT
		"id",
		FIRST_VALUE("id") OVER (
			PARTITION BY "organization_id", lower("host_key")
			ORDER BY ("host_key" = lower("host_key")) DESC, "last_seen_at" DESC NULLS LAST, "last_log_at" DESC NULLS LAST, "created_at" ASC, "id" ASC
		) AS "winner_id"
	FROM "hosts"
)
DELETE FROM "hosts"
WHERE "id" IN (SELECT "id" FROM ranked WHERE "id" <> "winner_id");--> statement-breakpoint
UPDATE "hosts"
SET "host_key" = lower("host_key")
WHERE "host_key" <> lower("host_key");--> statement-breakpoint
ALTER TABLE "hosts" ADD CONSTRAINT "hosts_host_key_lowercase_check" CHECK ("hosts"."host_key" = lower("hosts"."host_key"));
