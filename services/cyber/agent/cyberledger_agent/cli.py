"""CLI entrypoint for the CyberLedger SOAR responder agent."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import csv
import ctypes
import ipaddress
import json
import logging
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
from typing import Sequence
import urllib.error
import urllib.request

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
    is_windows,
)
from .shipper import FluentBitRelayServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberledger-agent",
        description="Zero-inbound CyberLedger SOAR firewall responder agent",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--env-file", help="Path to agent.env file to load defaults from")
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


def _post_json(url: str, payload: dict[str, object], timeout: float = 10) -> dict[str, object]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _cmd_auth(
    args: argparse.Namespace,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    file_env, _ = _safe_load_env_file(args.env_file)
    api_url = _resolve_setting(
        args.api_url,
        "CYBERLEDGER_API_URL",
        file_env,
        "https://api.cyberledger.dev",
    ).rstrip("/")
    hostname = _resolve_setting(
        args.hostname,
        "CYBERLEDGER_HOSTNAME",
        file_env,
        socket.gethostname(),
    )
    allowlist = _resolve_setting(
        args.allowlist,
        "CYBERLEDGER_LOCAL_ALLOWLIST",
        file_env,
        "",
    )

    if args.key_stdin:
        raw_key = sys.stdin.readline().strip()
        if not raw_key.startswith("cl_live_"):
            print("Error: API key must start with 'cl_live_'.", file=sys.stderr)
            return 2
        values = _build_agent_env_values(
            api_url=api_url,
            api_key=raw_key,
            hostname=hostname,
            allowlist=allowlist,
            dry_run=bool(args.dry_run),
            file_env=file_env,
        )
        try:
            write_agent_env_atomic(args.env_file, values)
        except PermissionError:
            print(
                f"Permission denied writing {args.env_file}. {_elevation_hint('cyberledger auth --key-stdin')}",
                file=sys.stderr,
            )
            return 1
        if not args.no_restart:
            _restart_agent_service()
        test_hint = "cyberledger test" if is_windows() else "sudo cyberledger test"
        print(f"Host paired! Run 'cyberledger status' or '{test_hint}' to verify.")
        return 0

    os_info = platform.platform()
    try:
        start_resp = _post_json(
            f"{api_url}/api/v1/device-auth/start",
            {"hostname": hostname, "os_info": os_info},
        )
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"Failed to start pairing: HTTP {exc.code} {detail}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        print(f"Failed to start pairing: {exc}", file=sys.stderr)
        return 1

    device_code = str(start_resp.get("device_code", "")).strip()
    user_code = str(start_resp.get("user_code", "")).strip()
    verification_uri = str(
        start_resp.get("verification_uri_complete") or start_resp.get("verification_uri") or ""
    ).strip()
    raw_interval = start_resp.get("interval", 5)
    interval = float(raw_interval) if isinstance(raw_interval, (int, float)) else 5.0

    if not device_code or not user_code or not verification_uri:
        print("Failed to start pairing: incomplete server response.", file=sys.stderr)
        return 1

    print("Open this URL in your browser to pair this host:")
    print(f"  {verification_uri}")
    print(f"Pairing code: {user_code}")
    print("Waiting for approval...", flush=True)

    while True:
        try:
            poll_resp = _post_json(
                f"{api_url}/api/v1/device-auth/poll",
                {"device_code": device_code},
            )
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            try:
                err_payload = json.loads(detail)
            except ValueError:
                err_payload = {}
            err_status = err_payload.get("status") if isinstance(err_payload, dict) else None
            if err_status == "denied":
                print("Pairing request was denied.", file=sys.stderr)
                return 1
            if err_status == "expired":
                print("Pairing code expired. Run 'cyberledger auth' to try again.", file=sys.stderr)
                return 1
            print(f"Pairing poll failed: HTTP {exc.code} {detail}", file=sys.stderr)
            return 1
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            print(f"Pairing poll failed: {exc}", file=sys.stderr)
            return 1

        status = str(poll_resp.get("status", "")).strip().lower()
        if status == "pending":
            sleep_fn(interval)
            continue
        if status == "approved":
            api_key = str(poll_resp.get("api_key", "")).strip()
            if not api_key.startswith("cl_live_"):
                print("Pairing failed: server returned an invalid API key.", file=sys.stderr)
                return 1
            values = _build_agent_env_values(
                api_url=api_url,
                api_key=api_key,
                hostname=hostname,
                allowlist=allowlist,
                dry_run=bool(args.dry_run),
                file_env=file_env,
            )
            try:
                write_agent_env_atomic(args.env_file, values)
            except PermissionError:
                print(
                    f"Permission denied writing {args.env_file}. {_elevation_hint('cyberledger auth')}",
                    file=sys.stderr,
                )
                return 1
            if not args.no_restart:
                _restart_agent_service()
            test_hint = "cyberledger test" if is_windows() else "sudo cyberledger test"
            print(f"Host paired! Run 'cyberledger status' or '{test_hint}' to verify.")
            return 0
        if status == "denied":
            print("Pairing request was denied.", file=sys.stderr)
            return 1
        if status == "expired":
            print("Pairing code expired. Run 'cyberledger auth' to try again.", file=sys.stderr)
            return 1

        print(f"Pairing failed: unexpected status '{status}'.", file=sys.stderr)
        return 1


def _cmd_status(args: argparse.Namespace) -> int:
    file_env, env_perm_denied = _safe_load_env_file(args.env_file)
    api_url = _resolve_setting(
        args.api_url,
        "CYBERLEDGER_API_URL",
        file_env,
        "https://api.cyberledger.dev",
    ).rstrip("/")
    hostname = _resolve_setting(None, "CYBERLEDGER_HOSTNAME", file_env, socket.gethostname())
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
        req = urllib.request.Request(f"{api_url}/health", method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if resp.status == 200 and payload.get("status") == "ok":
                api_status = f"ok (db={payload.get('database')}, redis={payload.get('redis')})"
                api_ok = True
            else:
                api_status = f"http {resp.status}"
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        api_status = f"error ({exc})"

    print(f"CyberLedger CLI {__version__}")
    print(f"  Service:   {service_state}")
    print(f"  API URL:   {api_url}")
    print(f"  API:       {api_status}")
    print(f"  Hostname:  {hostname}")
    print(f"  Backend:   {backend}")
    print(f"  Allowlist: {allowlist_file}")
    if env_perm_denied:
        hint = "re-run in Administrator PowerShell" if is_windows() else "re-run with sudo"
        print(f"  Note:      Could not read {args.env_file} ({hint} for full config)")
    return 0 if api_ok else 1


def _cmd_test(args: argparse.Namespace) -> int:
    file_env, env_perm_denied = _safe_load_env_file(args.env_file)
    api_url = _resolve_setting(
        args.api_url,
        "CYBERLEDGER_API_URL",
        file_env,
        "https://api.cyberledger.dev",
    ).rstrip("/")
    api_key = _resolve_setting(args.api_key, "CYBERLEDGER_API_KEY", file_env)
    hostname = _resolve_setting(args.hostname, "CYBERLEDGER_HOSTNAME", file_env, socket.gethostname())

    if not api_key:
        if env_perm_denied:
            print(
                f"Permission denied reading {args.env_file}. {_elevation_hint('cyberledger test')}",
                file=sys.stderr,
            )
            return 1
        print(
            f"Error: missing API key. Pass --api-key or set CYBERLEDGER_API_KEY / {DEFAULT_ENV_FILE}.",
            file=sys.stderr,
        )
        return 2

    if is_windows():
        event_payload: dict[str, object] = {
            "hostname": hostname,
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
            "hostname": hostname,
            "source_layer": "linux_auth",
            "events": [
                "sshd[9999]: Failed password for root from 203.0.113.45 port 54321 ssh2 (cyberledger cli test)"
            ],
        }

    body = json.dumps(event_payload).encode("utf-8")

    req = urllib.request.Request(
        f"{api_url}/api/v1/ingest",
        data=body,
        headers={"Content-Type": "application/json", "x-api-key": api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            print(
                f"Test event accepted: HTTP {resp.status} "
                f"(job_id={payload.get('job_id')}, accepted={payload.get('accepted')})"
            )
            return 0
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"Test event failed: HTTP {exc.code} {detail}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"Test event failed: {exc}", file=sys.stderr)
        return 1


def _cmd_allowlist(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if args.allowlist_cmd == "list":
        if not path.is_file():
            print(f"No allowlist file at {path}")
            return 0
        entries = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for entry in entries:
            print(entry)
        return 0

    if args.allowlist_cmd == "add":
        try:
            network = str(ipaddress.ip_network(args.cidr.strip(), strict=False))
        except ValueError as exc:
            print(f"Invalid IP or CIDR '{args.cidr}': {exc}", file=sys.stderr)
            return 2

        existing: list[str] = []
        if path.is_file():
            existing = [
                line.strip()
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        if network in existing:
            print(f"{network} is already in {path}")
            return 0

        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"{network}\n")
        print(f"Added {network} to {path}")
        return 0

    return 2


def _cmd_update(args: argparse.Namespace) -> int:
    if not _is_privileged():
        print(f"Permission denied: {_elevation_hint('cyberledger update')}", file=sys.stderr)
        return 1

    installer_url = (
        args.installer_url
        or os.environ.get("CYBERLEDGER_INSTALLER_URL")
        or DEFAULT_INSTALLER_URL
    ).strip()

    try:
        req = urllib.request.Request(installer_url, method="GET")
        with urllib.request.urlopen(req, timeout=20) as resp:
            script_bytes = resp.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"Failed to download installer from {installer_url}: {exc}", file=sys.stderr)
        return 1

    suffix = ".ps1" if is_windows() else ".sh"
    fd, tmp_path = tempfile.mkstemp(prefix="cyberledger-update-", suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(script_bytes)
        if is_windows():
            ps_bin = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
            cmd = [ps_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", tmp_path]
            if args.ref:
                cmd.extend(["-Ref", args.ref])
            if args.skip_fluent_bit:
                cmd.append("-SkipFluentBit")
        else:
            cmd = ["bash", tmp_path]
            if args.ref:
                cmd.extend(["--ref", args.ref])
            if args.skip_fluent_bit:
                cmd.append("--skip-fluent-bit")

        proc = subprocess.run(cmd, check=False)
        if proc.returncode != 0:
            return proc.returncode

        if Path(args.env_file).is_file():
            _restart_agent_service()
        print("CyberLedger updated successfully.")
        return 0
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def main_cli(
    argv: Sequence[str] | None = None,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "run":
        return main(args_list[1:])

    parser = argparse.ArgumentParser(
        prog="cyberledger",
        description="CyberLedger host CLI and SOAR responder (Linux & Windows)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run", help="Run the zero-inbound SOAR responder agent daemon")

    p_auth = sub.add_parser("auth", help="Pair this host with CyberLedger via browser or stdin key")
    p_auth.add_argument("--api-url", help="Override CyberLedger API URL")
    p_auth.add_argument("--hostname", help="Override host display name")
    p_auth.add_argument("--allowlist", help="Comma-separated local CIDRs never to block")
    p_auth.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Configure agent in dry-run mode without modifying firewall rules",
    )
    p_auth.add_argument("--env-file", default=DEFAULT_ENV_FILE, help="Path to agent.env")
    p_auth.add_argument(
        "--key-stdin",
        action="store_true",
        default=False,
        help="Read cl_live_ API key from stdin instead of browser device-code flow",
    )
    p_auth.add_argument(
        "--no-restart",
        action="store_true",
        default=False,
        help="Skip enabling/restarting cyberledger-agent.service",
    )

    p_status = sub.add_parser("status", help="Show agent service, config, and API health")
    p_status.add_argument("--env-file", default=DEFAULT_ENV_FILE, help="Path to agent.env")
    p_status.add_argument("--api-url", help="Override CyberLedger API URL")

    p_test = sub.add_parser("test", help="Send a synthetic test event to verify ingestion")
    p_test.add_argument("--env-file", default=DEFAULT_ENV_FILE, help="Path to agent.env")
    p_test.add_argument("--api-url", help="Override CyberLedger API URL")
    p_test.add_argument("--api-key", help="Override organization API key")
    p_test.add_argument("--hostname", help="Override hostname")

    p_allow = sub.add_parser("allowlist", help="Manage local lockout-protection CIDR allowlist")
    allow_sub = p_allow.add_subparsers(dest="allowlist_cmd", required=True)
    p_allow_list = allow_sub.add_parser("list", help="List allowlisted CIDRs")
    p_allow_list.add_argument("--file", default=DEFAULT_ALLOWLIST_FILE, help="Allowlist file path")
    p_allow_add = allow_sub.add_parser("add", help="Add an IP or CIDR to the local allowlist")
    p_allow_add.add_argument("cidr", help="IPv4/IPv6 address or CIDR (e.g. 203.0.113.10/32)")
    p_allow_add.add_argument("--file", default=DEFAULT_ALLOWLIST_FILE, help="Allowlist file path")

    p_update = sub.add_parser(
        "update",
        help="Update the cyberledger CLI, SOAR agent, and Fluent Bit collectors in place",
    )
    p_update.add_argument("--ref", help="GitHub branch or tag to update from (default: main)")
    p_update.add_argument("--installer-url", help="Override hosted install.sh URL")
    p_update.add_argument("--env-file", default=DEFAULT_ENV_FILE, help="Path to agent.env")
    p_update.add_argument(
        "--skip-fluent-bit",
        action="store_true",
        default=False,
        help="Skip updating Fluent Bit collectors",
    )

    parsed = parser.parse_args(args_list)
    if parsed.command == "auth":
        return _cmd_auth(parsed, sleep_fn=sleep_fn)
    if parsed.command == "status":
        return _cmd_status(parsed)
    if parsed.command == "test":
        return _cmd_test(parsed)
    if parsed.command == "allowlist":
        return _cmd_allowlist(parsed)
    if parsed.command == "update":
        return _cmd_update(parsed)
    return 2


if __name__ == "__main__":
    sys.exit(main())
