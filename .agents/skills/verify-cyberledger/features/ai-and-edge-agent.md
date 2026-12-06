# AI triage service and edge SOAR agent

CyberLedger's Python microservices provide two-stage AI threat triage with MITRE ATT&CK v15 RAG (`services/ai`) and a cross-platform zero-inbound host CLI + SOAR responder (`services/cyber/agent`) supporting Linux (`ufw`/`iptables`) and Windows Defender Firewall (`windows_firewall` via `netsh advfirewall`), plus a loopback Fluent Bit HTTP relay (`127.0.0.1:24224/ingest`).

## Sub-features

- `ai-health-and-analyze` serves `GET /health` and `POST /ai/v1/analyze` on FastAPI (`cyberledger_ai.app:app`), scoring IP profiles in Stage-1 and attaching MITRE ATT&CK v15 techniques + storyline in Stage-2 when `risk_score >= 75`.
- `agent-dry-run-soar` connects `cyberledger-agent` (or `cyberledger run`) outbound to `${API_URL}/agent` using `CYBERLEDGER_API_KEY` and `CYBERLEDGER_DRY_RUN=true`, registers the host as `online`, and ACKs `block`/`unblock` commands across `ufw`, `iptables`, `windows_firewall`, or `dry_run`.
- `agent-host-cli` provides `cyberledger auth` (browser device-code flow + `--key-stdin`), `cyberledger status`, `cyberledger test` (Linux SSH / Windows 4625 synthetic ingest), `cyberledger allowlist list|add`, and `cyberledger update`.
- `agent-fluent-relay` optionally exposes `POST http://127.0.0.1:24224/ingest` (`--enable-fluent-relay`) to batch Linux (`fluent-bit.conf`) or Windows (`fluent-bit-windows.conf`) Fluent Bit JSON records into `/api/v1/ingest`.

## How to get to it (user POV)

- Run `services/ai` locally (`uv run uvicorn cyberledger_ai.app:app --port 8000` in `services/ai`) or run its pytest suite (`uv run pytest` in `services/ai`).
- Run `cyberledger-agent` (`services/cyber/agent/.venv/bin/cyberledger-agent --api-url <url> --hostname <name>` with `CYBERLEDGER_API_KEY` and `CYBERLEDGER_DRY_RUN=true`) or install on Ubuntu/Debian via `services/cyber/scripts/install-agent.sh`.

## Driving it with control-cyberledger

Preconditions:

- Python virtual environments exist in `services/ai/.venv` and `services/cyber/agent/.venv` (install with `uv sync --dev` if missing).
- For live `/agent` Socket.io verification: `api` is healthy and an active `cl_live_` API key is set in `$RAW_API_KEY`.

- **Verify AI triage service tests.** Run `$H cli --save ai-agent/ai-pytest.json -- uv --directory services/ai run --extra dev pytest`. Exit code is `0` with Stage-1 URL-decode/heuristic and Stage-2 MITRE RAG tests passing.
- **Verify edge SOAR agent and CLI tests.** Run `$H cli --save ai-agent/agent-pytest.json -- uv --directory services/cyber/agent run --extra dev pytest`. Exit code is `0` with Linux/Windows firewall backends (`WindowsFirewallExecutor`, `ufw`, `iptables`), allowlist guard, `cyberledger` CLI (`auth`, `status`, `test`, `allowlist`, `update`), Socket.io client, and Fluent Bit relay tests passing.
- **Verify live dry-run agent connection (when `$RAW_API_KEY` is set).** Start `CYBERLEDGER_API_URL=http://127.0.0.1:<apiPort> CYBERLEDGER_API_KEY=$RAW_API_KEY CYBERLEDGER_HOSTNAME=verify-${CYBERLEDGER_VERIFY_RUN_ID} CYBERLEDGER_DRY_RUN=true services/cyber/agent/.venv/bin/cyberledger-agent`, confirm `Connected to .../agent` in stderr, and verify `GET /api/v1/hosts` shows `status: "online"`. Terminate the agent process when done.

## Gotchas

- `control-cyberledger launch` does not spawn `services/ai` or `services/cyber/agent` automatically; run them explicitly or verify their contract suites with `$H cli`.
- Never run `cyberledger-agent` without `CYBERLEDGER_DRY_RUN=true` in a shared dev container, as `ufw`/`iptables` backends require root firewall privileges.
- `POST /ai/v1/analyze` enforces `Authorization: Bearer <AI_INTERNAL_TOKEN>` whenever `AI_INTERNAL_TOKEN` is set in the environment.
