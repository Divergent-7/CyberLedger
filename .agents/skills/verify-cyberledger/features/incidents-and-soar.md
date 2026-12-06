# Incidents, forensic logs, allowlists, settings, and SOAR API

The CyberLedger control-plane REST API and Socket.io realtime gateway let authenticated organization members query correlated incidents and forensic logs, manage CIDR allowlists and SIEM/SOAR settings, trigger manual or automatic IP blocks/unblocks, and stream live host/incident/mitigation updates over `/dashboard` and `/agent`.

## Sub-features

- `incidents-api` lists correlated incidents (`GET /api/v1/incidents`), fetches detail with rolling IP profile and linked logs (`GET /api/v1/incidents/:id`), and updates status (`PATCH /api/v1/incidents/:id/status`).
- `logs-api` queries persisted normalized logs (`GET /api/v1/logs`) with filters for `source_layer`, `src_ip`, `host_id`, `incident_id`, `outcome`, `search`, and time window.
- `allowlists-and-lockout` manages protected CIDRs (`GET`/`POST`/`DELETE /api/v1/allowlists`) and rejects `POST /api/v1/mitigations/block` against any allowlisted IP with HTTP `409 Conflict`.
- `mitigations-soar` creates block/unblock mitigations (`POST /api/v1/mitigations/block`, `POST /api/v1/mitigations/unblock`), lists delivery status (`GET /api/v1/mitigations`), and dispatches commands to connected `/agent` sockets.
- `settings-and-hosts` reads/updates org SIEM & SOAR policy (`GET`/`PATCH /api/v1/settings`), clears org telemetry + Redis IP profiles (`POST /api/v1/settings/reset-telemetry`, owner/admin only), and lists registered hosts (`GET /api/v1/hosts`).

## How to get to it (user POV)

- Call `/api/v1/incidents`, `/api/v1/logs`, `/api/v1/hosts`, `/api/v1/allowlists`, `/api/v1/mitigations`, and `/api/v1/settings` on `api` with `Authorization: Bearer <neon-auth-jwt>` and `x-organization-id: <org-uuid>`.
- Connect Socket.io clients to `api:/dashboard` (JWT + `organizationId`) or `api:/agent` (`x-api-key` + `hostname`).

## Driving it with control-cyberledger

Preconditions:

- CyberLedger `api` is healthy (`$H doctor` reports `api.ok: true`).
- A valid owner/admin Neon Auth Bearer token (`$NEON_JWT`) and organization UUID (`$ORG_ID`) are available (e.g., from `GET /api/me` after workspace creation).

- **Verify unauthenticated guards.** Call control-plane endpoints without a token. Run `$H http GET /api/v1/incidents --service api --save soar/unauth-incidents.json` and `$H http GET /api/v1/settings --service api --save soar/unauth-settings.json`. Both return HTTP `401`.
- **Add an allowlist CIDR and verify lockout guard.** Create an allowlist entry and attempt to block it. Run `$H http POST /api/v1/allowlists --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json '{"cidr":"198.51.100.10/32","label":"Verify office IP"}' --save soar/allowlist-create.json`, then `$H http POST /api/v1/mitigations/block --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json '{"target_ip":"198.51.100.10","duration_minutes":15}' --save soar/lockout-409.json`. Allowlist creation returns `201`; blocking the allowlisted IP returns `409 Conflict`.
- **Create block and unblock mitigations.** Issue a block and unblock for a test attacker IP (`203.0.113.77`). Run `$H http POST /api/v1/mitigations/block --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json '{"target_ip":"203.0.113.77","duration_minutes":15}' --save soar/block-201.json` and `$H http POST /api/v1/mitigations/unblock --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json '{"target_ip":"203.0.113.77"}' --save soar/unblock-201.json`. Both return `201` with mitigation records persisted in `public.mitigations`.
- **Verify settings read/update, telemetry reset, and DB persistence.** Run `$H http PATCH /api/v1/settings --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json '{"auto_block_threshold":85}' --save soar/settings-patch.json`, `$H db-query 'SELECT auto_block_threshold FROM public.organization_settings WHERE organization_id = $1' --params "[\"$ORG_ID\"]" --save soar/db-settings.json`, and `$H http POST /api/v1/settings/reset-telemetry --service api --header "Authorization: Bearer $NEON_JWT" --header "x-organization-id: $ORG_ID" --json '{}' --save soar/reset-telemetry.json`. Settings patch returns `200` with `auto_block_threshold = 85` in DB; `reset-telemetry` returns `200` with `{ cleared: true, logsDeleted, incidentsDeleted, mitigationsDeleted }` while preserving hosts, API keys, allowlists, and settings.

## Gotchas

- `POST /api/v1/allowlists`, `DELETE /api/v1/allowlists/:id`, and `PATCH /api/v1/settings` require `owner` or `admin` role (`403` for `member`/`viewer`).
- Without `REDIS_URL`, `POST /api/v1/mitigations/block` still persists the mitigation and dispatches over in-process `/agent` sockets, but delayed auto-unblock scheduling (`cyberledger-soar` BullMQ queue) requires `REDIS_URL` and `worker`.
- Clean up test allowlists or delete the disposable test organization/user after verification.
