from __future__ import annotations

from cyberledger_agent.client import MitigationHandler
from cyberledger_agent.config import AgentConfig
from cyberledger_agent.firewall import DryRunFirewallExecutor
from cyberledger_agent.security import LocalAllowlist


def test_mitigation_handler_applies_valid_block_and_deduplicates_delivery_id() -> None:
    firewall = DryRunFirewallExecutor()
    allowlist = LocalAllowlist(entries=("198.51.100.0/24",))
    handler = MitigationHandler(allowlist=allowlist, firewall=firewall)

    payload = {
        "mitigation_id": "019a4f30-7c1b-7000-8000-000000000501",
        "delivery_id": "019a4f30-7c1b-7000-8000-000000000601",
        "action": "block",
        "target_ip": "203.0.113.45",
        "duration_minutes": 60,
        "expires_at": "2026-12-03T19:10:00.000Z",
        "issued_at": "2026-12-03T18:10:00.000Z",
    }

    ack1 = handler.handle(payload)
    assert ack1 == {"status": "applied", "error": None}
    assert "203.0.113.45" in firewall.blocked_ips

    # Replaying the exact same delivery_id returns cached ACK without re-running firewall.
    ack2 = handler.handle(payload)
    assert ack2 == {"status": "applied", "error": None}
    assert len(firewall.history) == 1

    # Unblocking with a new delivery_id removes the block.
    unblock_ack = handler.handle(
        {
            **payload,
            "delivery_id": "019a4f30-7c1b-7000-8000-000000000602",
            "action": "unblock",
        }
    )
    assert unblock_ack == {"status": "applied", "error": None}
    assert "203.0.113.45" not in firewall.blocked_ips


def test_mitigation_handler_rejects_allowlisted_and_malformed_payloads() -> None:
    firewall = DryRunFirewallExecutor()
    allowlist = LocalAllowlist(entries=("198.51.100.0/24",))
    handler = MitigationHandler(allowlist=allowlist, firewall=firewall)

    allowlisted_ack = handler.handle(
        {
            "mitigation_id": "m-1",
            "delivery_id": "d-1",
            "action": "block",
            "target_ip": "198.51.100.77",
        }
    )
    assert allowlisted_ack["status"] == "failed"
    assert "local host allowlist" in (allowlisted_ack["error"] or "")
    assert firewall.history == []

    bad_ip_ack = handler.handle(
        {
            "mitigation_id": "m-2",
            "delivery_id": "d-2",
            "action": "block",
            "target_ip": "203.0.113.45; id",
        }
    )
    assert bad_ip_ack["status"] == "failed"
    assert firewall.history == []

    bad_action_ack = handler.handle({"action": "reboot", "target_ip": "203.0.113.45"})
    assert bad_action_ack["status"] == "failed"

    non_dict_ack = handler.handle("not-an-object")
    assert non_dict_ack["status"] == "failed"


def test_agent_config_handshake_auth_matches_api_contract() -> None:
    config = AgentConfig.from_env(
        api_url="https://api.cyberledger.dev/",
        api_key="cl_live_test_key",
        hostname="Prod-Edge-01",
        host_key="Prod-Edge-01",
        host_ip="10.0.1.12",
        dry_run=True,
    )
    auth = config.handshake_auth()
    assert config.api_url == "https://api.cyberledger.dev"
    assert config.effective_backend() == "dry_run"
    assert auth["apiKey"] == "cl_live_test_key"
    assert auth["hostname"] == "Prod-Edge-01"
    assert auth["hostKey"] == "prod-edge-01"
    assert auth["hostIp"] == "10.0.1.12"
    assert auth["agentVersion"].startswith("cyberledger-agent/")
