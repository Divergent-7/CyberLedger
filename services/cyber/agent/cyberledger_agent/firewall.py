"""OS firewall executors (UFW, iptables, Windows Defender Firewall, and dry-run) with shell-free subprocess invocation."""

from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Literal, Protocol

from .config import FirewallBackend
from .security import IpAddress

logger = logging.getLogger(__name__)

MitigationAction = Literal["block", "unblock"]
SubprocessRunner = Callable[[list[str], float], subprocess.CompletedProcess[str]]


class FirewallExecutionError(RuntimeError):
    """Raised when an OS firewall command fails unexpectedly."""


@dataclass(frozen=True)
class FirewallResult:
    applied: bool
    detail: str


class FirewallExecutor(Protocol):
    def apply(self, action: MitigationAction, ip_obj: IpAddress) -> FirewallResult: ...


def _default_subprocess_runner(argv: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )


class DryRunFirewallExecutor:
    """In-memory firewall simulator for local development, CI, and non-root containers."""

    def __init__(self) -> None:
        self.blocked_ips: set[str] = set()
        self.history: list[tuple[MitigationAction, str]] = []

    def apply(self, action: MitigationAction, ip_obj: IpAddress) -> FirewallResult:
        canonical = str(ip_obj)
        self.history.append((action, canonical))
        if action == "block":
            self.blocked_ips.add(canonical)
            logger.info("[DRY-RUN] ufw insert 1 deny from %s comment cyberledger-soar", canonical)
            return FirewallResult(applied=True, detail=f"dry-run blocked {canonical}")

        self.blocked_ips.discard(canonical)
        logger.info("[DRY-RUN] ufw --force delete deny from %s", canonical)
        return FirewallResult(applied=True, detail=f"dry-run unblocked {canonical}")


class UfwFirewallExecutor:
    """Executes least-privilege UFW commands via explicit argv (never shell=True)."""

    def __init__(
        self,
        *,
        use_sudo: bool = True,
        ufw_bin: str = "/usr/sbin/ufw",
        timeout_s: float = 4.0,
        runner: SubprocessRunner = _default_subprocess_runner,
    ) -> None:
        self._use_sudo = use_sudo
        self._ufw_bin = ufw_bin
        self._timeout_s = timeout_s
        self._runner = runner

    def build_command(self, action: MitigationAction, ip_obj: IpAddress) -> list[str]:
        canonical = str(ip_obj)
        prefix = ["sudo", "-n"] if self._use_sudo else []
        if action == "block":
            return [
                *prefix,
                self._ufw_bin,
                "insert",
                "1",
                "deny",
                "from",
                canonical,
                "comment",
                "cyberledger-soar",
            ]
        return [
            *prefix,
            self._ufw_bin,
            "--force",
            "delete",
            "deny",
            "from",
            canonical,
        ]

    def apply(self, action: MitigationAction, ip_obj: IpAddress) -> FirewallResult:
        argv = self.build_command(action, ip_obj)
        try:
            proc = self._runner(argv, self._timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise FirewallExecutionError(f"UFW command timed out after {self._timeout_s}s") from exc
        except OSError as exc:
            raise FirewallExecutionError(f"Failed to execute UFW: {exc}") from exc

        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        lowered = combined.lower()

        if proc.returncode == 0:
            return FirewallResult(applied=True, detail=combined or f"ufw {action} {ip_obj}")

        # UFW reports non-zero in some versions when deleting an already absent rule.
        if action == "unblock" and (
            "could not delete non-existent rule" in lowered or "not found" in lowered
        ):
            return FirewallResult(applied=True, detail="rule already absent")

        if action == "block" and "skipping adding existing rule" in lowered:
            return FirewallResult(applied=True, detail="rule already present")

        raise FirewallExecutionError(
            f"UFW exited with code {proc.returncode}: {combined or 'no output'}"
        )


class IptablesFirewallExecutor:
    """Executes idempotent iptables / ip6tables INPUT DROP rules without shell invocation."""

    def __init__(
        self,
        *,
        use_sudo: bool = True,
        iptables_bin: str = "/usr/sbin/iptables",
        ip6tables_bin: str = "/usr/sbin/ip6tables",
        timeout_s: float = 4.0,
        runner: SubprocessRunner = _default_subprocess_runner,
    ) -> None:
        self._use_sudo = use_sudo
        self._iptables_bin = iptables_bin
        self._ip6tables_bin = ip6tables_bin
        self._timeout_s = timeout_s
        self._runner = runner

    def _binary_for(self, ip_obj: IpAddress) -> str:
        return (
            self._ip6tables_bin
            if isinstance(ip_obj, ipaddress.IPv6Address)
            else self._iptables_bin
        )

    def _prefix(self, ip_obj: IpAddress) -> list[str]:
        binary = self._binary_for(ip_obj)
        return ["sudo", "-n", binary] if self._use_sudo else [binary]

    def _run(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return self._runner(argv, self._timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise FirewallExecutionError(
                f"iptables command timed out after {self._timeout_s}s"
            ) from exc
        except OSError as exc:
            raise FirewallExecutionError(f"Failed to execute iptables: {exc}") from exc

    def apply(self, action: MitigationAction, ip_obj: IpAddress) -> FirewallResult:
        canonical = str(ip_obj)
        prefix = self._prefix(ip_obj)
        check_cmd = [*prefix, "-C", "INPUT", "-s", canonical, "-j", "DROP"]
        exists = self._run(check_cmd).returncode == 0

        if action == "block":
            if exists:
                return FirewallResult(applied=True, detail="rule already present")
            insert_cmd = [*prefix, "-I", "INPUT", "1", "-s", canonical, "-j", "DROP"]
            proc = self._run(insert_cmd)
            if proc.returncode != 0:
                detail = f"{proc.stdout}\n{proc.stderr}".strip()
                raise FirewallExecutionError(
                    f"iptables insert failed ({proc.returncode}): {detail or 'no output'}"
                )
            return FirewallResult(applied=True, detail=f"iptables dropped {canonical}")

        if not exists:
            return FirewallResult(applied=True, detail="rule already absent")

        delete_cmd = [*prefix, "-D", "INPUT", "-s", canonical, "-j", "DROP"]
        proc = self._run(delete_cmd)
        if proc.returncode != 0:
            detail = f"{proc.stdout}\n{proc.stderr}".strip()
            raise FirewallExecutionError(
                f"iptables delete failed ({proc.returncode}): {detail or 'no output'}"
            )
        return FirewallResult(applied=True, detail=f"iptables removed drop for {canonical}")


class WindowsFirewallExecutor:
    """Executes idempotent Windows Defender Firewall rules via netsh advfirewall without a shell."""

    RULE_PREFIX = "CyberLedger-SOAR-"

    def __init__(
        self,
        *,
        netsh_bin: str | None = None,
        timeout_s: float = 8.0,
        runner: SubprocessRunner = _default_subprocess_runner,
    ) -> None:
        self._netsh_bin = netsh_bin or shutil.which("netsh") or "netsh"
        self._timeout_s = timeout_s
        self._runner = runner

    def rule_name(self, ip_obj: IpAddress) -> str:
        return f"{self.RULE_PREFIX}{ip_obj}"

    def _run(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return self._runner(argv, self._timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise FirewallExecutionError(
                f"Windows Firewall (netsh) timed out after {self._timeout_s}s"
            ) from exc
        except OSError as exc:
            raise FirewallExecutionError(f"Failed to execute Windows Firewall (netsh): {exc}") from exc

    def apply(self, action: MitigationAction, ip_obj: IpAddress) -> FirewallResult:
        canonical = str(ip_obj)
        name = self.rule_name(ip_obj)

        if action == "block":
            show_cmd = [
                self._netsh_bin,
                "advfirewall",
                "firewall",
                "show",
                "rule",
                f"name={name}",
            ]
            if self._run(show_cmd).returncode == 0:
                return FirewallResult(applied=True, detail="rule already present")

            add_cmd = [
                self._netsh_bin,
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={name}",
                "dir=in",
                "action=block",
                f"remoteip={canonical}",
                "enable=yes",
                "profile=any",
                "description=CyberLedger SOAR automated block",
            ]
            proc = self._run(add_cmd)
            combined = f"{proc.stdout}\n{proc.stderr}".strip()
            if proc.returncode != 0:
                raise FirewallExecutionError(
                    f"Windows Firewall add rule failed ({proc.returncode}): {combined or 'no output'}"
                )
            return FirewallResult(applied=True, detail=combined or f"windows_firewall blocked {canonical}")

        delete_cmd = [
            self._netsh_bin,
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={name}",
        ]
        proc = self._run(delete_cmd)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        lowered = combined.lower()
        if proc.returncode == 0:
            return FirewallResult(applied=True, detail=combined or f"windows_firewall unblocked {canonical}")
        if "no rules match" in lowered:
            return FirewallResult(applied=True, detail="rule already absent")
        raise FirewallExecutionError(
            f"Windows Firewall delete rule failed ({proc.returncode}): {combined or 'no output'}"
        )


def create_firewall_executor(
    backend: FirewallBackend,
    *,
    use_sudo: bool = True,
    timeout_s: float = 4.0,
) -> FirewallExecutor:
    if backend == "dry_run":
        return DryRunFirewallExecutor()
    if backend == "ufw":
        return UfwFirewallExecutor(use_sudo=use_sudo, timeout_s=timeout_s)
    if backend == "iptables":
        return IptablesFirewallExecutor(use_sudo=use_sudo, timeout_s=timeout_s)
    if backend == "windows_firewall":
        return WindowsFirewallExecutor(timeout_s=max(timeout_s, 8.0))
    raise ValueError(f"Unknown firewall backend: {backend}")
