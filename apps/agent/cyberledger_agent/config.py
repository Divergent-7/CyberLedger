"""Configuration loading for the CyberLedger SOAR responder agent."""

from __future__ import annotations

import os
import platform
import shutil
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import AGENT_VERSION_STRING

FirewallBackend = Literal["ufw", "iptables", "windows_firewall", "dry_run"]


def is_windows() -> bool:
    """Return True when running on native Windows."""
    return os.name == "nt"


def default_config_dir() -> Path:
    """Return the platform-native CyberLedger config directory."""
    if is_windows():
        program_data = os.environ.get("ProgramData") or r"C:\ProgramData"
        return Path(program_data) / "CyberLedger"
    return Path("/etc/cyberledger")


def default_env_file() -> str:
    return str(default_config_dir() / "agent.env")


def default_allowlist_file() -> str:
    return str(default_config_dir() / "allowlist.txt")


def _is_wsl() -> bool:
    return "microsoft" in platform.release().lower()


def default_hostname() -> str:
    """Return a clean default host display name, distinguishing WSL from its Windows host."""
    base = socket.gethostname().strip()
    if not is_windows() and _is_wsl() and base and not base.lower().endswith("-wsl"):
        return f"{base}-wsl"
    return base


def detect_machine_id() -> str | None:
    """Return a stable OS machine identifier so renaming a host never creates a duplicate device."""
    if is_windows():
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as key:
                raw, _ = winreg.QueryValueEx(key, "MachineGuid")
                guid = str(raw).strip().lower()
                if guid:
                    return f"win-{guid}"
        except Exception:
            return None
        return None

    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            if candidate.is_file():
                mid = candidate.read_text(encoding="utf-8", errors="ignore").strip().lower()
                if mid:
                    return f"linux-{mid[:64]}"
        except OSError:
            continue
    return None


def default_host_key(hostname: str) -> str:
    """Prefer the stable OS machine ID, falling back to normalized hostname."""
    machine_id = detect_machine_id()
    if machine_id:
        return machine_id
    return hostname.strip().lower()


def _has_binary(name: str, fallback: str) -> bool:
    return bool(shutil.which(name)) or Path(fallback).is_file()


def default_firewall_backend() -> FirewallBackend:
    if is_windows():
        return "windows_firewall"
    if _is_wsl():
        if _has_binary("iptables", "/usr/sbin/iptables"):
            return "iptables"
        return "ufw"
    if _has_binary("ufw", "/usr/sbin/ufw"):
        return "ufw"
    if _has_binary("iptables", "/usr/sbin/iptables"):
        return "iptables"
    return "ufw"


def default_use_sudo() -> bool:
    return not is_windows()


def detect_os_info() -> str:
    """Return a concise OS string such as 'Ubuntu 24.04.1 LTS (Linux 6.8.0)' or 'Windows 11 (Build 10.0.22631)'."""
    if is_windows():
        release = platform.release() or "Windows"
        version = platform.version()
        if version:
            return f"Windows {release} (Build {version})"[:255]
        return f"Windows {release}"[:255]

    pretty_name: str | None = None
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        try:
            for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("PRETTY_NAME="):
                    pretty_name = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
        except OSError:
            pretty_name = None

    kernel = f"{platform.system()} {platform.release()}".strip()
    if pretty_name:
        return f"{pretty_name} ({kernel})"[:255]
    return (kernel or "Linux")[:255]


def detect_primary_ip() -> str | None:
    """Best-effort detection of the host's outbound interface IP without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            ip = sock.getsockname()[0]
            return ip if isinstance(ip, str) and ip else None
    except OSError:
        return None


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AgentConfig:
    api_url: str
    api_key: str
    hostname: str
    host_key: str
    host_ip: str | None = None
    os_info: str = ""
    agent_version: str = AGENT_VERSION_STRING
    firewall_backend: FirewallBackend = "ufw"
    dry_run: bool = False
    use_sudo: bool = True
    allowlist_file: Path | None = None
    allowlist_entries: tuple[str, ...] = ()
    protect_private_ranges: bool = False
    heartbeat_interval_s: float = 30.0
    command_timeout_s: float = 4.0
    fluent_relay_enabled: bool = False
    fluent_relay_host: str = "127.0.0.1"
    fluent_relay_port: int = 24224

    def effective_backend(self) -> FirewallBackend:
        return "dry_run" if self.dry_run else self.firewall_backend

    def handshake_auth(self) -> dict[str, str]:
        payload: dict[str, str] = {
            "apiKey": self.api_key,
            "hostname": self.hostname,
            "hostKey": self.host_key,
            "agentVersion": self.agent_version,
        }
        if self.host_ip:
            payload["hostIp"] = self.host_ip
        if self.os_info:
            payload["osInfo"] = self.os_info
        return payload

    @classmethod
    def from_env(
        cls,
        *,
        api_url: str | None = None,
        api_key: str | None = None,
        hostname: str | None = None,
        host_key: str | None = None,
        host_ip: str | None = None,
        firewall_backend: FirewallBackend | None = None,
        dry_run: bool | None = None,
        use_sudo: bool | None = None,
        allowlist_file: str | Path | None = None,
        protect_private_ranges: bool | None = None,
        heartbeat_interval_s: float | None = None,
        fluent_relay_enabled: bool | None = None,
        fluent_relay_port: int | None = None,
    ) -> AgentConfig:
        resolved_url = (
            api_url or os.environ.get("CYBERLEDGER_API_URL") or "http://localhost:4000"
        ).strip().rstrip("/")
        if not resolved_url.startswith(("http://", "https://")):
            raise ValueError("CYBERLEDGER_API_URL must start with http:// or https://")

        resolved_key = (api_key or os.environ.get("CYBERLEDGER_API_KEY") or "").strip()
        if not resolved_key:
            raise ValueError("CYBERLEDGER_API_KEY is required")

        resolved_hostname = (
            hostname or os.environ.get("CYBERLEDGER_HOSTNAME") or default_hostname()
        ).strip()
        if not resolved_hostname:
            raise ValueError("hostname must not be empty")

        resolved_host_key = (
            host_key or os.environ.get("CYBERLEDGER_HOST_KEY") or default_host_key(resolved_hostname)
        ).strip().lower()

        resolved_host_ip = (
            host_ip
            if host_ip is not None
            else os.environ.get("CYBERLEDGER_HOST_IP") or detect_primary_ip()
        )
        if resolved_host_ip is not None:
            resolved_host_ip = resolved_host_ip.strip() or None

        env_backend = (
            os.environ.get("CYBERLEDGER_FIREWALL_BACKEND", default_firewall_backend()).strip().lower()
        )
        resolved_backend: FirewallBackend
        if firewall_backend is not None:
            resolved_backend = firewall_backend
        elif env_backend in ("ufw", "iptables", "windows_firewall", "dry_run"):
            resolved_backend = env_backend  # type: ignore[assignment]
        else:
            raise ValueError(
                f"Unsupported CYBERLEDGER_FIREWALL_BACKEND '{env_backend}'. Expected ufw, iptables, windows_firewall, or dry_run."
            )

        resolved_dry_run = (
            dry_run
            if dry_run is not None
            else _parse_bool(os.environ.get("CYBERLEDGER_DRY_RUN"), default=False)
        )
        resolved_use_sudo = (
            use_sudo
            if use_sudo is not None
            else _parse_bool(os.environ.get("CYBERLEDGER_USE_SUDO"), default=default_use_sudo())
        )

        raw_allowlist_file = (
            str(allowlist_file)
            if allowlist_file is not None
            else os.environ.get("CYBERLEDGER_ALLOWLIST_FILE", default_allowlist_file())
        ).strip()
        resolved_allowlist_file = Path(raw_allowlist_file) if raw_allowlist_file else None

        raw_allowlist_env = os.environ.get("CYBERLEDGER_LOCAL_ALLOWLIST", "")
        allowlist_entries = tuple(
            item.strip() for item in raw_allowlist_env.split(",") if item.strip()
        )

        resolved_protect_private = (
            protect_private_ranges
            if protect_private_ranges is not None
            else _parse_bool(os.environ.get("CYBERLEDGER_PROTECT_PRIVATE_RANGES"), default=False)
        )

        resolved_heartbeat = (
            heartbeat_interval_s
            if heartbeat_interval_s is not None
            else float(os.environ.get("CYBERLEDGER_HEARTBEAT_INTERVAL_S", "30"))
        )
        if resolved_heartbeat < 2.0:
            raise ValueError("heartbeat_interval_s must be at least 2.0 seconds")

        resolved_relay_enabled = (
            fluent_relay_enabled
            if fluent_relay_enabled is not None
            else _parse_bool(os.environ.get("CYBERLEDGER_FLUENT_RELAY_ENABLED"), default=False)
        )
        resolved_relay_port = (
            fluent_relay_port
            if fluent_relay_port is not None
            else int(os.environ.get("CYBERLEDGER_FLUENT_RELAY_PORT", "24224"))
        )

        return cls(
            api_url=resolved_url,
            api_key=resolved_key,
            hostname=resolved_hostname,
            host_key=resolved_host_key,
            host_ip=resolved_host_ip,
            os_info=detect_os_info(),
            firewall_backend=resolved_backend,
            dry_run=resolved_dry_run,
            use_sudo=resolved_use_sudo,
            allowlist_file=resolved_allowlist_file,
            allowlist_entries=allowlist_entries,
            protect_private_ranges=resolved_protect_private,
            heartbeat_interval_s=resolved_heartbeat,
            fluent_relay_enabled=resolved_relay_enabled,
            fluent_relay_port=resolved_relay_port,
        )
