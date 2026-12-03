from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from cyberledger_agent.security import (
    LocalAllowlist,
    TargetIpValidationError,
    parse_strict_ip,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.45", "203.0.113.45"),
        ("  198.51.100.7  ", "198.51.100.7"),
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:203.0.113.45", "203.0.113.45"),
    ],
)
def test_parse_strict_ip_accepts_valid_addresses(raw: str, expected: str) -> None:
    parsed = parse_strict_ip(raw)
    assert str(parsed) == expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        None,
        12345,
        "203.0.113.0/24",
        "203.0.113.45; rm -rf /",
        "203.0.113.45 && whoami",
        "--help",
        "999.999.999.999",
        "example.com",
        "203.0.113.45:22",
    ],
)
def test_parse_strict_ip_rejects_invalid_or_injected_values(bad_input: object) -> None:
    with pytest.raises(TargetIpValidationError):
        parse_strict_ip(bad_input)


@pytest.mark.parametrize("dangerous_ip", ["127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "169.254.1.1"])
def test_local_allowlist_blocks_dangerous_system_addresses(dangerous_ip: str) -> None:
    allowlist = LocalAllowlist()
    with pytest.raises(TargetIpValidationError):
        allowlist.assert_safe_to_block(ipaddress.ip_address(dangerous_ip))


def test_local_allowlist_protects_host_ip_file_and_env_cidrs(tmp_path: Path) -> None:
    allowlist_file = tmp_path / "allowlist.txt"
    allowlist_file.write_text(
        "# Office VPN\n198.51.100.0/24 # corporate\n\ninvalid-line\n2001:db8:abcd::/48\n",
        encoding="utf-8",
    )

    allowlist = LocalAllowlist(
        entries=("203.0.113.10/32",),
        allowlist_file=allowlist_file,
        host_ip="192.0.2.55",
        protect_private_ranges=True,
    )

    for protected in ("192.0.2.55", "203.0.113.10", "198.51.100.42", "2001:db8:abcd::9", "10.0.1.5"):
        with pytest.raises(TargetIpValidationError):
            allowlist.assert_safe_to_block(ipaddress.ip_address(protected))

    # Public attacker IP outside all allowlists is permitted.
    allowlist.assert_safe_to_block(ipaddress.ip_address("203.0.113.99"))
