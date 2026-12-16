# cyberledger-agent

Zero-inbound CyberLedger host CLI, SOAR firewall responder agent, and Fluent Bit telemetry relay for Linux and Windows.

The host-side Cyber track components live in this app: the `cyberledger-agent` Python Socket.io client connects outbound to `@cyberledger/api`'s `/agent` namespace, validates incoming SOAR `mitigate` commands against strict IP syntax and a local CIDR allowlist, enforces firewall drops via least-privilege `ufw`, `iptables`, or Windows Defender Firewall (`netsh advfirewall`), returns `applied`/`failed` ACKs, and emits periodic heartbeats. Ready-to-deploy Fluent Bit templates and hardened host assets (systemd unit, sudoers drop-in, allowlist template) are bundled in `cyberledger_agent/assets/`.

## Quick Install

**Linux (Ubuntu / Debian / RHEL / WSL):**

```bash
curl -sSL https://www.cyberledger.dev/install.sh | sudo bash
sudo cyberledger auth
```

**Windows (Administrator PowerShell):**

```powershell
irm https://www.cyberledger.dev/install.ps1 | iex
cyberledger auth
```

Or headless with an API key:

```powershell
& ([scriptblock]::Create((irm https://www.cyberledger.dev/install.ps1))) -Key "cl_live_..."
```

## Quick Start (Dry-Run Local Dev)

```bash
cd apps/agent
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"

CYBERLEDGER_API_URL="http://localhost:4000" \
CYBERLEDGER_API_KEY="cl_live_..." \
CYBERLEDGER_HOSTNAME="dev-edge-01" \
cyberledger-agent --dry-run --enable-fluent-relay
```

## CLI Commands

- `cyberledger auth` — Pair this host with CyberLedger via browser device-code flow or `--key-stdin`
- `cyberledger status` — Show service status, configuration, and API health
- `cyberledger test` — Send a synthetic test event to verify ingestion
- `cyberledger allowlist list|add` — Manage local lockout-protection CIDR allowlists
- `cyberledger setup` — Configure host user, sudoers, systemd unit, and Fluent Bit (Linux)
- `cyberledger update` — Upgrade the CLI, agent, and collectors in place from PyPI
- `cyberledger uninstall` — Stop services and remove CyberLedger from the host
- `cyberledger run` — Run the SOAR responder daemon directly

## Security Guarantees

1. **Zero inbound ports:** The agent only opens an outbound WebSocket/TLS connection to `/agent`; no firewall port needs to be exposed on monitored servers.
2. **No shell execution:** Firewall binaries are invoked via `subprocess.run(argv, shell=False)` using canonicalized `ipaddress` strings only.
3. **Dual lockout protection:** In addition to server-side PostgreSQL CIDR allowlists, the agent refuses to block loopback, unspecified, multicast, link-local, its own host IP, or any CIDR listed in `/etc/cyberledger/allowlist.txt` or `CYBERLEDGER_LOCAL_ALLOWLIST`.
4. **Idempotent replay:** Offline hosts receive pending mitigations chronologically on reconnect; already-applied rules and duplicate `delivery_id`s succeed cleanly without duplicating firewall entries.

## Running Tests

```bash
cd apps/agent
pytest
```

## Links

- Website: https://www.cyberledger.dev
- Security Console: https://app.cyberledger.dev
- Source: https://github.com/Divergent-7/CyberLedger
