"""CLI entrypoint for the CyberLedger SOAR responder agent."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import csv
import ctypes
import ipaddress
import logging
import math
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Annotated, Optional, Sequence

import httpx
from rich.console import Console
from rich.table import Table
import typer

try:
    import grp
except ImportError:  # pragma: no cover - Windows
    grp = None  # type: ignore[assignment]

from . import __version__
from .client import SoarAgentClient
from .config import (
    AgentConfig,
    default_allowlist_file,
    default_env_file,
    default_firewall_backend,
    default_host_key,
    default_hostname,
    is_windows,
)
from .shipper import FluentBitRelayServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberledger-agent",
        description="Zero-inbound CyberLedger SOAR firewall responder agent",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--env-file", help=f"Path to agent.env file to load defaults from (default: {default_env_file()})"
    )
    parser.add_argument("--api-url", help="CyberLedger API base URL (env: CYBERLEDGER_API_URL)")
    parser.add_argument("--api-key", help="Organization API key (env: CYBERLEDGER_API_KEY)")
    parser.add_argument("--hostname", help="Host display name (env: CYBERLEDGER_HOSTNAME)")
    parser.add_argument("--host-key", help="Stable host identifier (env: CYBERLEDGER_HOST_KEY)")
    parser.add_argument("--host-ip", help="Host IP address (env: CYBERLEDGER_HOST_IP)")
    parser.add_argument(
        "--firewall-backend",
        choices=("ufw", "iptables", "windows_firewall", "dry_run"),
        help="Firewall backend (env: CYBERLEDGER_FIREWALL_BACKEND, default: ufw on Linux, windows_firewall on Windows)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=None,
        help="Validate and simulate firewall changes without modifying OS firewall rules",
    )
    parser.add_argument(
        "--no-sudo",
        action="store_true",
        default=False,
        help="Invoke firewall binary directly without sudo -n (for root containers or Windows)",
    )
    parser.add_argument(
        "--allowlist-file",
        help=f"Path to newline-separated local CIDR allowlist (default: {default_allowlist_file()})",
    )
    parser.add_argument(
        "--protect-private-ranges",
        action="store_true",
        default=None,
        help="Refuse to block RFC1918/ULA private IP addresses",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        help="Seconds between Socket.io heartbeats (default: 30)",
    )
    parser.add_argument(
        "--enable-fluent-relay",
        action="store_true",
        default=None,
        help="Run loopback HTTP relay (127.0.0.1:24224/ingest) for Fluent Bit batches",
    )
    parser.add_argument(
        "--fluent-relay-port",
        type=int,
        help="Loopback port for Fluent Bit HTTP relay (default: 24224)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Logging verbosity (default: INFO)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    if args.env_file:
        file_values = load_env_file(args.env_file)
    else:
        # `cyberledger auth` writes here; a manual `cyberledger run` must see it too.
        # systemd's unprivileged user may not read the file, but it gets the same values via EnvironmentFile=.
        file_values, _ = _safe_load_env_file(DEFAULT_ENV_FILE)
    for key, value in file_values.items():
        os.environ.setdefault(key, value)

    try:
        config = AgentConfig.from_env(
            api_url=args.api_url,
            api_key=args.api_key,
            hostname=args.hostname,
            host_key=args.host_key,
            host_ip=args.host_ip,
            firewall_backend=args.firewall_backend,
            dry_run=args.dry_run,
            use_sudo=False if args.no_sudo else None,
            allowlist_file=args.allowlist_file,
            protect_private_ranges=args.protect_private_ranges,
            heartbeat_interval_s=args.heartbeat_interval,
            fluent_relay_enabled=args.enable_fluent_relay,
            fluent_relay_port=args.fluent_relay_port,
        )
    except ValueError as exc:
        logging.error("Configuration error: %s", exc)
        return 2

    agent = SoarAgentClient(config)
    relay: FluentBitRelayServer | None = None

    def _handle_signal(signum: int, _frame: object) -> None:
        logging.info("Received signal %d; shutting down cyberledger-agent", signum)
        agent.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        if config.fluent_relay_enabled:
            relay = FluentBitRelayServer(config)
            relay.start()
        agent.run_forever()
    finally:
        if relay is not None:
            relay.stop()

    return 0


DEFAULT_ENV_FILE = default_env_file()
DEFAULT_ALLOWLIST_FILE = default_allowlist_file()
DEFAULT_INSTALLER_URL = (
    "https://www.cyberledger.dev/install.ps1"
    if is_windows()
    else "https://www.cyberledger.dev/install.sh"
)
WINDOWS_AGENT_TASK_NAME = "CyberLedgerAgent"
WINDOWS_FLUENT_SERVICE_NAME = "CyberLedgerFluentBit"


def _is_privileged() -> bool:
    if is_windows():
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return True


def _elevation_hint(cmd: str) -> str:
    if is_windows():
        return f"Run PowerShell as Administrator: {cmd}"
    return f"Run with sudo: sudo {cmd}"


def load_env_file(path: str | Path) -> dict[str, str]:
    """Read KEY=VALUE pairs from an agent.env file without mutating os.environ."""
    env_path = Path(path)
    if not env_path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _safe_load_env_file(path: str | Path) -> tuple[dict[str, str], bool]:
    """Load agent.env, returning (values, permission_denied) without raising on EACCES."""
    try:
        return load_env_file(path), False
    except PermissionError:
        return {}, True


def _resolve_setting(
    explicit: str | None,
    env_key: str,
    file_env: dict[str, str],
    default: str = "",
) -> str:
    if explicit:
        return explicit.strip()
    if os.environ.get(env_key):
        return os.environ[env_key].strip()
    if file_env.get(env_key):
        return file_env[env_key].strip()
    return default


def write_agent_env_atomic(path: str | Path, values: dict[str, str]) -> None:
    """Atomically write KEY=VALUE pairs to agent.env with 0640 permissions."""
    env_path = Path(path)
    env_path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(f"{key}={value}\n" for key, value in values.items())

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=env_path.parent,
            prefix=f".{env_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())

        if not is_windows():
            os.chmod(tmp_path, 0o640)
            if hasattr(os, "geteuid") and os.geteuid() == 0 and grp is not None:
                try:
                    group_info = grp.getgrnam("cyberledger")
                    os.chown(tmp_path, 0, group_info.gr_gid)
                except KeyError:
                    pass

        os.replace(tmp_path, env_path)

        if is_windows():
            icacls_bin = shutil.which("icacls") or shutil.which("icacls.exe")
            if icacls_bin:
                proc = subprocess.run(
                    [
                        icacls_bin,
                        str(env_path),
                        "/inheritance:r",
                        "/grant:r",
                        "*S-1-5-18:F",
                        "*S-1-5-32-544:F",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    logging.warning(
                        "Failed to tighten ACLs on %s: %s",
                        env_path,
                        (proc.stderr or proc.stdout).strip(),
                    )
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _restart_agent_service() -> None:
    if is_windows():
        schtasks = shutil.which("schtasks")
        if schtasks:
            subprocess.run(
                [schtasks, "/End", "/TN", WINDOWS_AGENT_TASK_NAME],
                capture_output=True,
                text=True,
                check=False,
            )
            subprocess.run(
                [schtasks, "/Run", "/TN", WINDOWS_AGENT_TASK_NAME],
                capture_output=True,
                text=True,
                check=False,
            )
        sc_bin = shutil.which("sc") or shutil.which("sc.exe")
        if sc_bin:
            subprocess.run(
                [sc_bin, "start", WINDOWS_FLUENT_SERVICE_NAME],
                capture_output=True,
                text=True,
                check=False,
            )
        return

    if not shutil.which("systemctl"):
        return
    subprocess.run(
        ["systemctl", "enable", "--now", "cyberledger-agent.service"],
        capture_output=True,
        text=True,
        check=False,
    )
    subprocess.run(
        ["systemctl", "restart", "cyberledger-agent.service"],
        capture_output=True,
        text=True,
        check=False,
    )


def _get_service_state() -> str:
    if is_windows():
        schtasks = shutil.which("schtasks")
        if not schtasks:
            return "not-installed"
        proc = subprocess.run(
            [schtasks, "/Query", "/TN", WINDOWS_AGENT_TASK_NAME, "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            if not _is_privileged():
                return "unknown (run as Administrator)"
            return "not-installed"
        rows = list(csv.reader(proc.stdout.strip().splitlines()))
        if rows and len(rows[0]) >= 3:
            raw_state = rows[0][2].strip().lower()
            if raw_state == "running":
                return "active"
            return raw_state or "unknown"
        return "unknown"

    if not shutil.which("systemctl"):
        return "not-installed"
    proc = subprocess.run(
        ["systemctl", "is-active", "cyberledger-agent.service"],
        capture_output=True,
        text=True,
        check=False,
    )
    return (proc.stdout or proc.stderr or "unknown").strip() or "unknown"


def _build_agent_env_values(
    *,
    api_url: str,
    api_key: str,
    hostname: str,
    allowlist: str,
    dry_run: bool,
    file_env: dict[str, str],
) -> dict[str, str]:
    merged: dict[str, str] = {
        "CYBERLEDGER_API_URL": api_url,
        "CYBERLEDGER_API_KEY": api_key,
        "CYBERLEDGER_HOSTNAME": hostname,
        "CYBERLEDGER_HOST_KEY": file_env.get("CYBERLEDGER_HOST_KEY") or default_host_key(hostname),
        "CYBERLEDGER_FIREWALL_BACKEND": file_env.get(
            "CYBERLEDGER_FIREWALL_BACKEND", default_firewall_backend()
        ),
        "CYBERLEDGER_DRY_RUN": "true" if dry_run else file_env.get("CYBERLEDGER_DRY_RUN", "false"),
        "CYBERLEDGER_ALLOWLIST_FILE": file_env.get(
            "CYBERLEDGER_ALLOWLIST_FILE", DEFAULT_ALLOWLIST_FILE
        ),
        "CYBERLEDGER_LOCAL_ALLOWLIST": allowlist,
        "CYBERLEDGER_FLUENT_RELAY_ENABLED": file_env.get(
            "CYBERLEDGER_FLUENT_RELAY_ENABLED", "true"
        ),
        "CYBERLEDGER_FLUENT_RELAY_PORT": file_env.get("CYBERLEDGER_FLUENT_RELAY_PORT", "24224"),
    }
    if is_windows():
        merged["CYBERLEDGER_USE_SUDO"] = file_env.get("CYBERLEDGER_USE_SUDO", "false")
    for key, value in file_env.items():
        if key not in merged:
            merged[key] = value
    return merged


def _post_json(url: str, payload: dict[str, object], timeout: float = 10.0) -> dict[str, object]:
    resp = httpx.post(url, json=payload, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def _stdout_console() -> Console:
    return Console(highlight=False, soft_wrap=True)


def _stderr_console() -> Console:
    return Console(stderr=True, highlight=False, soft_wrap=True)


def _version_callback(value: bool) -> None:
    if value:
        _stdout_console().print(f"cyberledger {__version__}")
        raise typer.Exit(code=0)


def _create_cli_app(*, sleep_fn: Callable[[float], None] = time.sleep) -> typer.Typer:
    app = typer.Typer(
        name="cyberledger",
        help="CyberLedger host CLI and SOAR responder (Linux & Windows)",
        no_args_is_help=True,
        add_completion=False,
    )
    allowlist_app = typer.Typer(
        name="allowlist",
        help="Manage local lockout-protection CIDR allowlist",
        no_args_is_help=True,
    )
    app.add_typer(allowlist_app, name="allowlist")

    @app.callback()
    def _root(
        version: Annotated[
            Optional[bool],
            typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version"),
        ] = None,
    ) -> None:
        _ = version

    @app.command("run", help="Run the zero-inbound SOAR responder agent daemon")
    def cmd_run() -> None:
        raise typer.Exit(code=main([]))

    @app.command("setup", help="Configure host user, UFW sudoers, systemd unit, and Fluent Bit")
    def cmd_setup(
        skip_fluent_bit: Annotated[
            bool,
            typer.Option("--skip-fluent-bit", help="Skip installing and configuring Fluent Bit"),
        ] = False,
    ) -> None:
        from cyberledger_agent.setup_host import setup_linux_host

        out = _stdout_console()
        err = _stderr_console()
        if is_windows():
            err.print("cyberledger setup is currently supported on Linux hosts only.")
            raise typer.Exit(code=1)
        if not _is_privileged():
            err.print(f"Permission denied: {_elevation_hint('cyberledger setup')}")
            raise typer.Exit(code=1)

        try:
            setup_linux_host(skip_fluent_bit=skip_fluent_bit)
        except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            err.print(f"Host setup failed: {exc}")
            raise typer.Exit(code=1)
        out.print("CyberLedger host setup complete.")

    @app.command("auth", help="Pair this host with CyberLedger via browser or stdin key")
    def cmd_auth(
        api_url: Annotated[Optional[str], typer.Option("--api-url", help="Override CyberLedger API URL")] = None,
        hostname: Annotated[Optional[str], typer.Option("--hostname", help="Override host display name")] = None,
        allowlist: Annotated[Optional[str], typer.Option("--allowlist", help="Comma-separated local CIDRs never to block")] = None,
        dry_run: Annotated[bool, typer.Option("--dry-run", help="Configure agent in dry-run mode without modifying firewall rules")] = False,
        env_file: Annotated[str, typer.Option("--env-file", help="Path to agent.env")] = DEFAULT_ENV_FILE,
        key_stdin: Annotated[bool, typer.Option("--key-stdin", help="Read cl_live_ API key from stdin instead of browser device-code flow")] = False,
        no_restart: Annotated[bool, typer.Option("--no-restart", help="Skip enabling/restarting cyberledger-agent.service")] = False,
    ) -> None:
        out = _stdout_console()
        err = _stderr_console()
        file_env, _ = _safe_load_env_file(env_file)
        resolved_api_url = _resolve_setting(
            api_url,
            "CYBERLEDGER_API_URL",
            file_env,
            "https://api.cyberledger.dev",
        ).rstrip("/")
        resolved_hostname = _resolve_setting(
            hostname,
            "CYBERLEDGER_HOSTNAME",
            file_env,
            default_hostname(),
        )
        resolved_allowlist = _resolve_setting(
            allowlist,
            "CYBERLEDGER_LOCAL_ALLOWLIST",
            file_env,
            "",
        )

        if key_stdin:
            raw_key = sys.stdin.readline().strip()
            if not raw_key.startswith("cl_live_"):
                err.print("Error: API key must start with 'cl_live_'.")
                raise typer.Exit(code=2)
            values = _build_agent_env_values(
                api_url=resolved_api_url,
                api_key=raw_key,
                hostname=resolved_hostname,
                allowlist=resolved_allowlist,
                dry_run=dry_run,
                file_env=file_env,
            )
            try:
                write_agent_env_atomic(env_file, values)
            except PermissionError:
                err.print(
                    f"Permission denied writing {env_file}. {_elevation_hint('cyberledger auth --key-stdin')}"
                )
                raise typer.Exit(code=1)
            if not no_restart:
                _restart_agent_service()
            test_hint = "cyberledger test" if is_windows() else "sudo cyberledger test"
            out.print(f"Host paired! Run 'cyberledger status' or '{test_hint}' to verify.")
            return

        os_info = platform.platform()
        try:
            start_resp = _post_json(
                f"{resolved_api_url}/api/v1/device-auth/start",
                {"hostname": resolved_hostname, "os_info": os_info},
            )
        except httpx.HTTPStatusError as exc:
            err.print(f"Failed to start pairing: HTTP {exc.response.status_code} {exc.response.text}")
            raise typer.Exit(code=1)
        except (httpx.HTTPError, ValueError) as exc:
            err.print(f"Failed to start pairing: {exc}")
            raise typer.Exit(code=1)

        device_code = str(start_resp.get("device_code", "")).strip()
        user_code = str(start_resp.get("user_code", "")).strip()
        verification_uri = str(
            start_resp.get("verification_uri_complete") or start_resp.get("verification_uri") or ""
        ).strip()
        raw_interval = start_resp.get("interval", 5)
        interval = float(raw_interval) if isinstance(raw_interval, (int, float)) else 5.0
        raw_expires_in = start_resp.get("expires_in", 600)
        expires_in = float(raw_expires_in) if isinstance(raw_expires_in, (int, float)) else 600.0
        # A deploy or network blip must not throw away a code the user may be approving right now,
        # so transient poll errors are retried until the code would have expired anyway.
        transient_retries_left = max(1, math.ceil(expires_in / max(interval, 1.0)))

        if not device_code or not user_code or not verification_uri:
            err.print("Failed to start pairing: incomplete server response.")
            raise typer.Exit(code=1)

        out.print("Open this URL in your browser to pair this host:")
        out.print(f"  {verification_uri}")
        out.print(f"Pairing code: [bold]{user_code}[/bold]")
        out.print("Waiting for approval...")

        with out.status("Waiting for browser approval...", spinner="dots") if sys.stdout.isatty() else _null_context():
            while True:
                try:
                    poll_resp = _post_json(
                        f"{resolved_api_url}/api/v1/device-auth/poll",
                        {"device_code": device_code},
                    )
                except (httpx.HTTPStatusError, httpx.TransportError) as exc:
                    if isinstance(exc, httpx.HTTPStatusError):
                        code = exc.response.status_code
                        reason = f"HTTP {code} {exc.response.text}"
                        transient = code == 429 or code >= 500
                    else:
                        reason = str(exc) or type(exc).__name__
                        transient = True
                    transient_retries_left -= 1
                    if not transient or transient_retries_left <= 0:
                        err.print(f"Pairing poll failed: {reason}")
                        raise typer.Exit(code=1)
                    err.print(f"Pairing poll failed ({reason}); retrying...")
                    sleep_fn(interval)
                    continue
                except (httpx.HTTPError, ValueError) as exc:
                    err.print(f"Pairing poll failed: {exc}")
                    raise typer.Exit(code=1)

                status = str(poll_resp.get("status", "")).strip().lower()
                if status == "pending":
                    sleep_fn(interval)
                    continue
                if status == "approved":
                    api_key = str(poll_resp.get("api_key", "")).strip()
                    if not api_key.startswith("cl_live_"):
                        err.print("Pairing failed: server returned an invalid API key.")
                        raise typer.Exit(code=1)
                    values = _build_agent_env_values(
                        api_url=resolved_api_url,
                        api_key=api_key,
                        hostname=resolved_hostname,
                        allowlist=resolved_allowlist,
                        dry_run=dry_run,
                        file_env=file_env,
                    )
                    try:
                        write_agent_env_atomic(env_file, values)
                    except PermissionError:
                        err.print(
                            f"Permission denied writing {env_file}. {_elevation_hint('cyberledger auth')}"
                        )
                        raise typer.Exit(code=1)
                    if not no_restart:
                        _restart_agent_service()
                    test_hint = "cyberledger test" if is_windows() else "sudo cyberledger test"
                    out.print(f"Host paired! Run 'cyberledger status' or '{test_hint}' to verify.")
                    return
                if status == "denied":
                    err.print("Pairing request was denied.")
                    raise typer.Exit(code=1)
                if status == "expired":
                    err.print("Pairing code expired. Run 'cyberledger auth' to try again.")
                    raise typer.Exit(code=1)

                err.print(f"Pairing failed: unexpected status '{status}'.")
                raise typer.Exit(code=1)

    @app.command("status", help="Show agent service, config, and API health")
    def cmd_status(
        env_file: Annotated[str, typer.Option("--env-file", help="Path to agent.env")] = DEFAULT_ENV_FILE,
        api_url: Annotated[Optional[str], typer.Option("--api-url", help="Override CyberLedger API URL")] = None,
    ) -> None:
        out = _stdout_console()
        file_env, env_perm_denied = _safe_load_env_file(env_file)
        resolved_api_url = _resolve_setting(
            api_url,
            "CYBERLEDGER_API_URL",
            file_env,
            "https://api.cyberledger.dev",
        ).rstrip("/")
        hostname = _resolve_setting(None, "CYBERLEDGER_HOSTNAME", file_env, default_hostname())
        backend = _resolve_setting(
            None, "CYBERLEDGER_FIREWALL_BACKEND", file_env, default_firewall_backend()
        )
        allowlist_file = _resolve_setting(
            None,
            "CYBERLEDGER_ALLOWLIST_FILE",
            file_env,
            DEFAULT_ALLOWLIST_FILE,
        )

        service_state = _get_service_state()

        api_status = "unreachable"
        api_ok = False
        try:
            resp = httpx.get(f"{resolved_api_url}/health", timeout=5.0)
            payload = resp.json()
            if resp.status_code == 200 and payload.get("status") == "ok":
                api_status = f"ok (db={payload.get('database')}, redis={payload.get('redis')})"
                api_ok = True
            else:
                api_status = f"http {resp.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            api_status = f"error ({exc})"

        table = Table(
            title=f"CyberLedger CLI {__version__}",
            show_header=False,
            box=None,
            pad_edge=False,
        )
        table.add_column("Field", style="bold")
        table.add_column("Value")
        table.add_row("Service:", service_state)
        table.add_row("API URL:", resolved_api_url)
        table.add_row("API:", api_status)
        table.add_row("Hostname:", hostname)
        table.add_row("Backend:", backend)
        table.add_row("Allowlist:", allowlist_file)
        if env_perm_denied:
            hint = "re-run in Administrator PowerShell" if is_windows() else "re-run with sudo"
            table.add_row("Note:", f"Could not read {env_file} ({hint} for full config)")
        out.print(table)
        raise typer.Exit(code=0 if api_ok else 1)

    @app.command("test", help="Send a synthetic test event to verify ingestion")
    def cmd_test(
        env_file: Annotated[str, typer.Option("--env-file", help="Path to agent.env")] = DEFAULT_ENV_FILE,
        api_url: Annotated[Optional[str], typer.Option("--api-url", help="Override CyberLedger API URL")] = None,
        api_key: Annotated[Optional[str], typer.Option("--api-key", help="Override organization API key")] = None,
        hostname: Annotated[Optional[str], typer.Option("--hostname", help="Override hostname")] = None,
    ) -> None:
        out = _stdout_console()
        err = _stderr_console()
        file_env, env_perm_denied = _safe_load_env_file(env_file)
        resolved_api_url = _resolve_setting(
            api_url,
            "CYBERLEDGER_API_URL",
            file_env,
            "https://api.cyberledger.dev",
        ).rstrip("/")
        resolved_api_key = _resolve_setting(api_key, "CYBERLEDGER_API_KEY", file_env)
        resolved_hostname = _resolve_setting(
            hostname, "CYBERLEDGER_HOSTNAME", file_env, default_hostname()
        )
        resolved_host_key = _resolve_setting(
            None, "CYBERLEDGER_HOST_KEY", file_env, default_host_key(resolved_hostname)
        ).lower()

        if not resolved_api_key:
            if env_perm_denied:
                err.print(
                    f"Permission denied reading {env_file}. {_elevation_hint('cyberledger test')}"
                )
                raise typer.Exit(code=1)
            err.print(
                f"Error: missing API key. Pass --api-key or set CYBERLEDGER_API_KEY / {DEFAULT_ENV_FILE}."
            )
            raise typer.Exit(code=2)

        if is_windows():
            event_payload: dict[str, object] = {
                "hostname": resolved_hostname,
                "host_key": resolved_host_key,
                "source_layer": "linux_auth",
                "service_name": "windows_security",
                "events": [
                    {
                        "source_layer": "linux_auth",
                        "service_name": "windows_security",
                        "EventID": 4625,
                        "Channel": "Security",
                        "ProviderName": "Microsoft-Windows-Security-Auditing",
                        "TargetUserName": "Administrator",
                        "IpAddress": "203.0.113.45",
                        "IpPort": "54321",
                        "LogonType": "10",
                        "message": "Windows Security EventID=4625: Failed logon for Administrator from 203.0.113.45 port 54321 (LogonType=10, cyberledger cli test)",
                    }
                ],
            }
        else:
            event_payload = {
                "hostname": resolved_hostname,
                "host_key": resolved_host_key,
                "source_layer": "linux_auth",
                "events": [
                    "sshd[9999]: Failed password for root from 203.0.113.45 port 54321 ssh2 (cyberledger cli test)"
                ],
            }

        try:
            resp = httpx.post(
                f"{resolved_api_url}/api/v1/ingest",
                json=event_payload,
                headers={"x-api-key": resolved_api_key},
                timeout=10.0,
            )
            resp.raise_for_status()
            payload = resp.json()
            out.print(
                f"Test event accepted: HTTP {resp.status_code} "
                f"(job_id={payload.get('job_id')}, accepted={payload.get('accepted')})"
            )
        except httpx.HTTPStatusError as exc:
            err.print(f"Test event failed: HTTP {exc.response.status_code} {exc.response.text}")
            raise typer.Exit(code=1)
        except (httpx.HTTPError, ValueError) as exc:
            err.print(f"Test event failed: {exc}")
            raise typer.Exit(code=1)

    @allowlist_app.command("list", help="List allowlisted CIDRs")
    def cmd_allowlist_list(
        file: Annotated[str, typer.Option("--file", help="Allowlist file path")] = DEFAULT_ALLOWLIST_FILE,
    ) -> None:
        out = _stdout_console()
        path = Path(file)
        if not path.is_file():
            out.print(f"No allowlist file at {path}")
            return
        entries = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for entry in entries:
            out.print(entry)

    @allowlist_app.command("add", help="Add an IP or CIDR to the local allowlist")
    def cmd_allowlist_add(
        cidr: Annotated[str, typer.Argument(help="IPv4/IPv6 address or CIDR (e.g. 203.0.113.10/32)")],
        file: Annotated[str, typer.Option("--file", help="Allowlist file path")] = DEFAULT_ALLOWLIST_FILE,
    ) -> None:
        out = _stdout_console()
        err = _stderr_console()
        path = Path(file)
        try:
            network = str(ipaddress.ip_network(cidr.strip(), strict=False))
        except ValueError as exc:
            err.print(f"Invalid IP or CIDR '{cidr}': {exc}")
            raise typer.Exit(code=2)

        existing: list[str] = []
        if path.is_file():
            existing = [
                line.strip()
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        if network in existing:
            out.print(f"{network} is already in {path}")
            return

        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"{network}\n")
        out.print(f"Added {network} to {path}")

    @app.command(
        "update",
        help="Update the cyberledger CLI, SOAR agent, and Fluent Bit collectors in place from PyPI",
    )
    def cmd_update(
        package_spec: Annotated[
            Optional[str],
            typer.Option(
                "--package-spec",
                help="Override package spec to install (default: cyberledger-agent from PyPI)",
            ),
        ] = None,
        installer_url: Annotated[
            Optional[str],
            typer.Option("--installer-url", help="Override hosted installer URL"),
        ] = None,
        env_file: Annotated[str, typer.Option("--env-file", help="Path to agent.env")] = DEFAULT_ENV_FILE,
        skip_fluent_bit: Annotated[
            bool,
            typer.Option("--skip-fluent-bit", help="Skip updating Fluent Bit collectors"),
        ] = False,
    ) -> None:
        out = _stdout_console()
        err = _stderr_console()
        if not _is_privileged():
            err.print(f"Permission denied: {_elevation_hint('cyberledger update')}")
            raise typer.Exit(code=1)

        resolved_installer_url = (
            installer_url
            or os.environ.get("CYBERLEDGER_INSTALLER_URL")
            or DEFAULT_INSTALLER_URL
        ).strip()

        try:
            with out.status(f"Downloading installer from {resolved_installer_url}...", spinner="dots") if sys.stdout.isatty() else _null_context():
                resp = httpx.get(resolved_installer_url, timeout=20.0, follow_redirects=True)
                resp.raise_for_status()
                script_bytes = resp.content
        except httpx.HTTPError as exc:
            err.print(f"Failed to download installer from {resolved_installer_url}: {exc}")
            raise typer.Exit(code=1)

        suffix = ".ps1" if is_windows() else ".sh"
        fd, tmp_path = tempfile.mkstemp(prefix="cyberledger-update-", suffix=suffix)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(script_bytes)
            run_env = os.environ.copy()
            if is_windows():
                ps_bin = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
                cmd = [ps_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", tmp_path]
                if package_spec:
                    cmd.extend(["-PackageSpec", package_spec])
                if skip_fluent_bit:
                    cmd.append("-SkipFluentBit")
            else:
                cmd = ["bash", tmp_path]
                if package_spec:
                    run_env["CYBERLEDGER_PACKAGE_SPEC"] = package_spec
                if skip_fluent_bit:
                    run_env["CYBERLEDGER_SKIP_FLUENT_BIT"] = "true"

            proc = subprocess.run(cmd, env=run_env, check=False)
            if proc.returncode != 0:
                raise typer.Exit(code=proc.returncode)

            if Path(env_file).is_file():
                _restart_agent_service()
            out.print("CyberLedger updated successfully.")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    @app.command(
        "uninstall",
        help="Stop CyberLedger services and remove the agent and collector configuration",
    )
    def cmd_uninstall(
        keep_config: Annotated[
            bool,
            typer.Option(
                "--keep-config",
                help="Keep agent.env and allowlist.txt while removing services and binaries",
            ),
        ] = False,
    ) -> None:
        from cyberledger_agent.setup_host import uninstall_linux_host, uninstall_windows_host

        out = _stdout_console()
        err = _stderr_console()
        if not _is_privileged():
            err.print(f"Permission denied: {_elevation_hint('cyberledger uninstall')}")
            raise typer.Exit(code=1)

        try:
            if is_windows():
                uninstall_windows_host(keep_config=keep_config)
            else:
                uninstall_linux_host(keep_config=keep_config)
        except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            err.print(f"Uninstall failed: {exc}")
            raise typer.Exit(code=1)

        if keep_config:
            out.print("CyberLedger uninstalled (configuration preserved).")
        else:
            out.print("CyberLedger uninstalled.")

    return app


class _null_context:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_args: object) -> None:
        return None


def main_cli(
    argv: Sequence[str] | None = None,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "run":
        return main(args_list[1:])

    app = _create_cli_app(sleep_fn=sleep_fn)
    try:
        result = app(args=args_list, prog_name="cyberledger", standalone_mode=False)
        return int(result) if isinstance(result, int) else 0
    except typer.Exit as exc:
        return int(exc.exit_code)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0


if __name__ == "__main__":
    sys.exit(main_cli())
