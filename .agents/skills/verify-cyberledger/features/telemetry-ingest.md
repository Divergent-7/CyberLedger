# Telemetry ingestion and normalization

Telemetry ingestion accepts batches of up to 500 raw log events from Linux or Windows server agents at `POST /api/v1/ingest` using `x-api-key`, enqueues each batch onto the `cyberledger-ingest` BullMQ queue, and processes events asynchronously in the worker across four log layers (`firewall` [UFW, Windows `pfirewall.log`, WFP `5152`/`5157`], `nginx`, `linux_auth` [SSH/PAM/sudo and Windows Security `4625`/`4624`/`4740`/`4672`/`4720`], `custom_app`) while dropping benign noise, persisting surviving rows to Postgres, and publishing `logs:ingested` to `/dashboard`.

## Sub-features

- `ingest-auth-reject` rejects requests missing `x-api-key` or carrying malformed/revoked keys with HTTP `401`.
- `ingest-validation` rejects empty `events`, missing `hostname`, or missing `source_layer` with HTTP `400`.
- `ingest-enqueue` accepts a valid multi-layer batch with HTTP `202` and returns `status: "accepted"`, `job_id`, `accepted`, and `received_at`.
- `ingest-worker-normalize` consumes the queued batch, upserts the host in `public.hosts`, normalizes Linux and Windows fields into `public.normalized_logs`, publishes `logs:ingested` (up to 50 rows/batch) over Redis Pub/Sub to `/dashboard`, drops default noise (such as `GET /health 200` on `nginx`), updates rolling 1h Redis IP profiles, runs AI/heuristic triage (`riskScore >= 40` upserts `public.incidents` and publishes `incident:upserted`), and triggers auto-SOAR blocking when `riskScore >= autoBlockThreshold`.

## How to get to it (user POV)

- Send `POST http://127.0.0.1:<apiPort>/api/v1/ingest` with header `x-api-key: <cl_live_...>` and a JSON batch body.
- Observe the BullMQ worker processing the batch and inspect resulting rows in `public.hosts` and `public.normalized_logs`.

## Driving it with control-cyberledger

Preconditions:

- `REDIS_URL` is configured in `.env`/`.env.local` and reachable (`api` `/health` reports `"redis": "ok"`). If `REDIS_URL` is unset, report this unmet precondition immediately — do not weaken the journey.
- Stack launched with `$H launch --services api,worker` and `$H doctor` reports `"healthy": true`.
- An active `cl_live_` API key for a test organization is set in `$RAW_API_KEY` (see [API key provisioning and management](./api-keys.md)).

- **Verify missing API key rejection.** Send a request without `x-api-key`. Run `$H http POST /api/v1/ingest --service api --json '{"hostname":"unauth-host","source_layer":"linux_auth","events":["test"]}' --save ingest/unauth.json`. Response status is `401` with `Missing API key`.
- **Verify payload validation.** Send a valid API key with an empty `events` array. Run `$H http POST /api/v1/ingest --service api --header "x-api-key: $RAW_API_KEY" --json '{"hostname":"bad-batch","source_layer":"linux_auth","events":[]}' --save ingest/invalid-batch.json`. Response status is `400`.
- **Ingest a mixed 3-event batch.** Send one `linux_auth` SSH failure (must persist), one `nginx` `GET /health 200` (must be dropped by default noise filter), and one `nginx` `POST /login 401` (must persist). Run `$H http POST /api/v1/ingest --service api --header "x-api-key: $RAW_API_KEY" --json "{\"hostname\":\"verify-${CYBERLEDGER_VERIFY_RUN_ID}\",\"host_ip\":\"10.0.4.20\",\"events\":[{\"source_layer\":\"linux_auth\",\"message\":\"sshd[101]: Failed password for root from 203.0.113.42 port 51234 ssh2\"},{\"source_layer\":\"nginx\",\"message\":\"10.0.4.12 - - [03/Dec/2026:18:00:00 +0000] \\\"GET /health HTTP/1.1\\\" 200 15\"},{\"source_layer\":\"nginx\",\"message\":\"203.0.113.42 - - [03/Dec/2026:18:00:01 +0000] \\\"POST /login HTTP/1.1\\\" 401 42\"}]}" --save ingest/accepted.json`. Response status is `202` with `"status": "accepted"`, `"accepted": 3`, and a non-empty `job_id`.
- **Verify host upsert in Postgres.** Confirm the worker created/updated the host row. Run `$H db-query 'SELECT id, host_key, hostname, ip_address, last_log_at FROM public.hosts WHERE hostname = $1' --params "[\"verify-${CYBERLEDGER_VERIFY_RUN_ID}\"]" --save ingest/db-host.json`. `rowCount` is `1` and `ip_address` is `10.0.4.20`.
- **Verify normalized logs and noise filter in Postgres.** Confirm exactly 2 surviving rows were inserted (the `/health 200` line was dropped). Run `$H db-query 'SELECT l.source_layer, l.src_ip, l.username, l.http_method, l.endpoint, l.status_code, l.action, l.outcome, l.severity_initial FROM public.normalized_logs l JOIN public.hosts h ON h.id = l.host_id WHERE h.hostname = $1 ORDER BY l.source_layer' --params "[\"verify-${CYBERLEDGER_VERIFY_RUN_ID}\"]" --save ingest/db-logs.json`. `rowCount` is `2`: one `linux_auth` row (`src_ip: "203.0.113.42"`, `username: "root"`, `action: "ssh_login"`, `outcome: "failure"`, `severity_initial: "high"`) and one `nginx` row (`src_ip: "203.0.113.42"`, `http_method: "POST"`, `endpoint: "/login"`, `status_code: 401`).

## Gotchas

- Without `REDIS_URL`, `api` still boots and `/health` returns `200` with `"redis": "unconfigured"`, but `POST /api/v1/ingest` returns HTTP `503 Service Unavailable` (`Ingestion queue is unavailable`) and `worker` (which runs both `cyberledger-ingest` and `cyberledger-soar` BullMQ queues) exits immediately on startup.
- Ingestion is asynchronous: after receiving `202 Accepted`, allow the worker a moment to flush the job before asserting on `public.hosts`, `public.normalized_logs`, and `public.incidents`.
- Well-formed unknown or revoked API keys are negative-cached in Redis for `15` seconds (`60` seconds for active keys); malformed key formats are rejected before caching. Use a distinct throwaway key when testing invalid keys.
- Revoke the test API key after completing verification so no live ingestion credentials remain active.
