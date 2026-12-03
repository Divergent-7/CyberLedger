# CyberLedger Edge SOAR Agent & Telemetry Collectors (`services/cyber`)

This directory contains the host-side Cyber track components for monitored Linux servers:

- **`agent/` (`cyberledger-agent`):** Zero-inbound Python Socket.io client that connects outbound to `@cyberledger/api`'s `/agent` namespace, validates incoming SOAR `mitigate` commands against strict IP syntax and a local CIDR allowlist, enforces firewall drops via least-privilege `ufw` (or `iptables`), returns `applied`/`failed` ACKs, and emits periodic heartbeats.
- **`fluent-bit/`:** Ready-to-deploy Fluent Bit 3.x templates tailing UFW (`firewall`), Nginx (`nginx`), Linux SSH/sudo (`linux_auth`), and optional JSON app logs (`custom_app`), shipping batches to `cyberledger-agent`'s loopback HTTP relay (`127.0.0.1:24224/ingest`), which wraps them into `POST /api/v1/ingest` batch envelopes.
- **`scripts/`:** Hardened `systemd` service unit, least-privilege `sudoers` drop-in, local allowlist template, and Ubuntu/Debian installer (`install-agent.sh`).

## Quick Start (Dry-Run Local Dev)

```bash
cd services/cyber/agent
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"

CYBERLEDGER_API_URL="http://localhost:4000" \
CYBERLEDGER_API_KEY="cl_live_..." \
CYBERLEDGER_HOSTNAME="dev-edge-01" \
cyberledger-agent --dry-run --enable-fluent-relay
```

## Production Linux Host Install (Ubuntu / Debian)

```bash
sudo services/cyber/scripts/install-agent.sh \
  --api-url https://api.cyberledger.dev \
  --key cl_live_... \
  --allowlist "198.51.100.10/32"
```

## Security Guarantees

1. **Zero inbound ports:** The agent only opens an outbound WebSocket/TLS connection to `/agent`; no firewall port needs to be exposed on monitored servers.
2. **No shell execution:** Firewall binaries are invoked via `subprocess.run(argv, shell=False)` using canonicalized `ipaddress` strings only.
3. **Dual lockout protection:** In addition to server-side PostgreSQL CIDR allowlists, the agent refuses to block loopback, unspecified, multicast, link-local, its own host IP, or any CIDR listed in `/etc/cyberledger/allowlist.txt` or `CYBERLEDGER_LOCAL_ALLOWLIST`.
4. **Idempotent replay:** Offline hosts receive pending mitigations chronologically on reconnect; already-applied rules and duplicate `delivery_id`s succeed cleanly without duplicating firewall entries.

## Running Tests

```bash
cd services/cyber/agent
pytest
```
