# cyberledger-agent

Zero-inbound CyberLedger host CLI, SOAR firewall responder agent, and Fluent Bit telemetry relay for Linux and Windows.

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

## CLI Commands

- `cyberledger auth` — Pair this host with CyberLedger via browser device-code flow or `--key-stdin`
- `cyberledger status` — Show service status, configuration, and API health
- `cyberledger test` — Send a synthetic test event to verify ingestion
- `cyberledger allowlist list|add` — Manage local lockout-protection CIDR allowlists
- `cyberledger setup` — Configure host user, sudoers, systemd unit, and Fluent Bit (Linux)
- `cyberledger update` — Upgrade the CLI, agent, and collectors in place from PyPI
- `cyberledger uninstall` — Stop services and remove CyberLedger from the host
- `cyberledger run` — Run the SOAR responder daemon directly

## Links

- Website: https://www.cyberledger.dev
- Security Console: https://app.cyberledger.dev
- Source: https://github.com/Divergent-7/CyberLedger
