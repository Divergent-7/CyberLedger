from __future__ import annotations

import ipaddress
import subprocess

import pytest

from cyberledger_agent.firewall import (
    DryRunFirewallExecutor,
    FirewallExecutionError,
    IptablesFirewallExecutor,
    UfwFirewallExecutor,
)


def _completed(argv: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=argv, returncode=returncode, stdout=stdout, stderr=stderr)


def test_ufw_executor_builds_safe_argv_and_handles_idempotency() -> None:
    recorded: list[list[str]] = []

    def fake_runner(argv: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        recorded.append(argv)
        assert timeout_s == 4.0
        if argv[3] == "insert":
            return _completed(argv, 0, stdout="Rule inserted")
        return _completed(argv, 1, stderr="Could not delete non-existent rule")

    executor = UfwFirewallExecutor(use_sudo=True, runner=fake_runner)
    ip_obj = ipaddress.ip_address("203.0.113.45")

    block_res = executor.apply("block", ip_obj)
    assert block_res.applied is True
    assert recorded[0] == [
        "sudo",
        "-n",
        "/usr/sbin/ufw",
        "insert",
        "1",
        "deny",
        "from",
        "203.0.113.45",
        "comment",
        "cyberledger-soar",
    ]

    # Deleting a rule that is already absent still succeeds idempotently.
    unblock_res = executor.apply("unblock", ip_obj)
    assert unblock_res.applied is True
    assert recorded[1] == [
        "sudo",
        "-n",
        "/usr/sbin/ufw",
        "--force",
        "delete",
        "deny",
        "from",
        "203.0.113.45",
    ]


def test_ufw_executor_raises_on_real_error_or_timeout() -> None:
    def failing_runner(argv: list[str], _timeout_s: float) -> subprocess.CompletedProcess[str]:
        return _completed(argv, 1, stderr="sudo: a password is required")

    executor = UfwFirewallExecutor(runner=failing_runner)
    with pytest.raises(FirewallExecutionError, match="password is required"):
        executor.apply("block", ipaddress.ip_address("203.0.113.45"))

    def timeout_runner(argv: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout_s)

    slow_executor = UfwFirewallExecutor(runner=timeout_runner, timeout_s=1.5)
    with pytest.raises(FirewallExecutionError, match="timed out"):
        slow_executor.apply("block", ipaddress.ip_address("203.0.113.45"))


def test_iptables_executor_selects_ipv4_and_ipv6_binaries_idempotently() -> None:
    recorded: list[list[str]] = []

    def fake_runner(argv: list[str], _timeout_s: float) -> subprocess.CompletedProcess[str]:
        recorded.append(argv)
        if "-C" in argv:
            # First block check says rule does not exist; unblock check says it exists.
            return _completed(argv, 1 if len(recorded) == 1 else 0)
        return _completed(argv, 0)

    executor = IptablesFirewallExecutor(use_sudo=False, runner=fake_runner)

    executor.apply("block", ipaddress.ip_address("203.0.113.45"))
    assert recorded[0] == ["/usr/sbin/iptables", "-C", "INPUT", "-s", "203.0.113.45", "-j", "DROP"]
    assert recorded[1] == ["/usr/sbin/iptables", "-I", "INPUT", "1", "-s", "203.0.113.45", "-j", "DROP"]

    executor.apply("unblock", ipaddress.ip_address("2001:db8::45"))
    assert recorded[2] == ["/usr/sbin/ip6tables", "-C", "INPUT", "-s", "2001:db8::45", "-j", "DROP"]
    assert recorded[3] == ["/usr/sbin/ip6tables", "-D", "INPUT", "-s", "2001:db8::45", "-j", "DROP"]


def test_dry_run_firewall_tracks_in_memory_state() -> None:
    executor = DryRunFirewallExecutor()
    ip_obj = ipaddress.ip_address("203.0.113.45")

    assert executor.apply("block", ip_obj).applied is True
    assert "203.0.113.45" in executor.blocked_ips

    assert executor.apply("unblock", ip_obj).applied is True
    assert "203.0.113.45" not in executor.blocked_ips
    assert executor.history == [("block", "203.0.113.45"), ("unblock", "203.0.113.45")]
