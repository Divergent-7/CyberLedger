#!/usr/bin/env python3
"""Lab attack runner for the CyberLedger graduation-project lab.

Runs a fixed set of attack templates against the team's own victim VM on an
isolated VirtualBox host-only network (192.168.56.0/24) and writes an honest
notes.csv row after every session finishes.

Block mode (--block train|test) runs many sessions in parallel instead, each
from its own lab address in its own network namespace, plus normal users.

Standard library only. The target address is a constant in this file and is
never read from CLI arguments, environment variables or the config file.
"""

from __future__ import annotations

import argparse
import copy
import csv
import fcntl
import html
import http.cookiejar
import ipaddress
import json
import math
import os
import random
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from datetime import date, datetime, time as dt_time, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Sequence

TARGET_IP = "192.168.56.102"
ATTACKER_IP = "192.168.56.101"
SAFETY_RETRY_SECONDS = 300
LAB_SUBNET = ipaddress.IPv4Network("192.168.56.0/24")
LABELS = ("port_scan", "brute_force", "slow_brute_force", "sql_injection", "web_scan")
# Each day these run once fast and once slowly, for about 5-12 minutes, so the
# training table gets many rows per attack. slow_brute_force is always slow.
PACED_LABELS = ("port_scan", "brute_force", "sql_injection", "web_scan")
Pace = Literal["fast", "slow"]
CSV_HEADER = ["start", "end", "from_ip", "label", "tool_and_command", "notes"]
CSV_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
MIN_GAP_MINUTES = 65
MIN_SESSIONS_PER_LABEL_PER_DAY = 2
STATE_VERSION = 1
DEFAULT_CONFIG_PATH = Path(__file__).with_name("config.json")

# Default wordlist paths shipped by Kali Linux.
KALI_ROCKYOU = "/usr/share/wordlists/rockyou.txt"
KALI_WEB_WORDLISTS = tuple(
    f"/usr/share/wordlists/{name}"
    for name in (
        "dirb/common.txt",
        "dirb/big.txt",
        "dirb/small.txt",
        "dirbuster/directory-list-2.3-small.txt",
        "wfuzz/general/common.txt",
    )
)

DEFAULT_SESSION_TIMEOUTS_MINUTES = {
    "port_scan": 15,
    "brute_force": 20,
    # Lab 1's slow sessions took 44.5 minutes; leave room above that.
    "slow_brute_force": 60,
    "sql_injection": 15,
    "web_scan": 15,
}
DEFAULT_ESTIMATED_DURATIONS_MINUTES = {
    "port_scan": 5,
    "brute_force": 8,
    "slow_brute_force": 45,
    "sql_injection": 5,
    "web_scan": 5,
}

FORBIDDEN_CONFIG_KEYS = {
    "target",
    "target_ip",
    "target_host",
    "host",
    "host_ip",
    "victim",
    "victim_ip",
    "destination",
}
DVWA_BASE_PATH_RE = re.compile(r"/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?")
USERNAME_RE = re.compile(r"[A-Za-z0-9._-]+")
HYDRA_SUCCESS_RE = re.compile(
    r"\[\d+\]\[ssh\]\s+host:\s+\S+\s+login:\s+(\S+)\s+password:\s+(\S+)"
)


class ConfigError(RuntimeError):
    """Raised for invalid or unsafe configuration."""


class SafetyError(RuntimeError):
    """Raised when the lab safety guard refuses to run."""


class StateError(RuntimeError):
    """Raised when the resume state file cannot be trusted."""


class DvwaError(RuntimeError):
    """Raised when logging in to DVWA fails."""


class CommandError(RuntimeError):
    """Raised when an attack command cannot be built."""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScheduleConfig:
    end_time: datetime | None = None
    sessions_per_label_per_day: int = MIN_SESSIONS_PER_LABEL_PER_DAY
    min_gap_seconds: int = MIN_GAP_MINUTES * 60
    max_gap_seconds: int = 110 * 60
    start_jitter_seconds: int = 5 * 60


@dataclass(frozen=True)
class DvwaConfig:
    base_path: str = "/DVWA"
    username: str = "admin"
    password: str = "password"


@dataclass(frozen=True)
class SshConfig:
    usernames: tuple[str, ...] = ("testuser", "admin", "ubuntu", "msfadmin", "pi")
    wordlist: Path = Path(KALI_ROCKYOU)
    valid_password: str | None = None
    brute_password_min: int = 15
    brute_password_max: int = 40
    slow_password_count: int = 30
    threads: tuple[int, ...] = (4, 8, 16)


@dataclass(frozen=True)
class WebConfig:
    wordlists: tuple[Path, ...] = tuple(Path(path) for path in KALI_WEB_WORDLISTS)
    threads: tuple[int, ...] = (10, 20, 30)


@dataclass(frozen=True)
class OutputConfig:
    notes_csv: Path = Path("notes.csv")
    jsonl_log: Path = Path("sessions.jsonl")
    state_file: Path = Path("state.json")
    session_log_dir: Path = Path("session_logs")


@dataclass(frozen=True)
class BlockSize:
    attacks_per_label: int
    normal_users: int


DEFAULT_BLOCK_SIZES = {"train": BlockSize(12, 16), "test": BlockSize(8, 12)}


def lab_addresses(first: int, last: int) -> tuple[str, ...]:
    """192.168.56.<first> to 192.168.56.<last>."""
    return tuple(str(LAB_SUBNET[n]) for n in range(first, last + 1))


@dataclass(frozen=True)
class BlockConfig:
    sizes: dict[str, BlockSize] = field(
        default_factory=lambda: dict(DEFAULT_BLOCK_SIZES)
    )
    address_pool: tuple[str, ...] = lab_addresses(115, 254)
    gap_seconds: tuple[float, float] = (20, 60)
    port_scan_pause_seconds: float = 200
    browse_seconds: tuple[int, int] = (10 * 60, 60 * 60)
    tail_seconds: float = 10 * 60

    def __post_init__(self) -> None:
        allowed = {str(host) for host in LAB_SUBNET.hosts()} - {ATTACKER_IP, TARGET_IP}
        for address in self.address_pool:
            if address not in allowed:
                raise ConfigError(
                    f"block.address_pool address {address} is not allowed: use "
                    f"{LAB_SUBNET} host addresses other than {ATTACKER_IP} "
                    f"(the attacker) and {TARGET_IP} (the target)"
                )


@dataclass(frozen=True)
class Config:
    schedule: ScheduleConfig
    dvwa: DvwaConfig
    ssh: SshConfig
    web: WebConfig
    output: OutputConfig
    timeouts_seconds: dict[str, int]
    estimated_durations_seconds: dict[str, int]
    config_dir: Path
    block: BlockConfig = field(default_factory=BlockConfig)

    @classmethod
    def defaults(cls, config_dir: Path = Path(".")) -> "Config":
        return cls(
            schedule=ScheduleConfig(),
            dvwa=DvwaConfig(),
            ssh=SshConfig(),
            web=WebConfig(),
            output=OutputConfig(
                notes_csv=config_dir / "notes.csv",
                jsonl_log=config_dir / "sessions.jsonl",
                state_file=config_dir / "state.json",
                session_log_dir=config_dir / "session_logs",
            ),
            timeouts_seconds={
                k: v * 60 for k, v in DEFAULT_SESSION_TIMEOUTS_MINUTES.items()
            },
            estimated_durations_seconds={
                k: v * 60 for k, v in DEFAULT_ESTIMATED_DURATIONS_MINUTES.items()
            },
            config_dir=config_dir,
        )


def _reject_forbidden_keys(node: Any, trail: str = "") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            where = f"{trail}.{key}" if trail else str(key)
            if str(key).strip().lower() in FORBIDDEN_CONFIG_KEYS:
                raise ConfigError(
                    f"config key '{where}' is not allowed: "
                    f"the target is fixed to {TARGET_IP} and cannot be configured"
                )
            _reject_forbidden_keys(value, where)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _reject_forbidden_keys(value, f"{trail}[{index}]")


def _check_keys(node: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if node is None:
        return {}
    if not isinstance(node, dict):
        raise ConfigError(f"{where} must be a JSON object")
    unknown = sorted(set(node) - allowed)
    if unknown:
        raise ConfigError(f"unknown key(s) in {where}: {', '.join(unknown)}")
    return node


def _section(raw: dict[str, Any], key: str, allowed: set[str]) -> dict[str, Any]:
    return _check_keys(raw.get(key), allowed, key)


def _int_value(value: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} must be an integer")
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return value


def _seconds_value(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ConfigError(f"{name} must be a number of seconds >= 0")
    return value


def _range_value(value: Any, name: str, parse: Callable[[Any, str], Any]) -> Any:
    if not isinstance(value, list) or len(value) != 2:
        raise ConfigError(f"{name} must be a [low, high] pair")
    low, high = (parse(item, name) for item in value)
    if high < low:
        raise ConfigError(f"{name} must be [low, high] with low <= high")
    return (low, high)


def _pool_bound(value: Any, name: str) -> int:
    try:
        address = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ConfigError(f"{name} must be an IPv4 address in {LAB_SUBNET}") from exc
    if address not in LAB_SUBNET:
        raise ConfigError(f"{name} must be an IPv4 address in {LAB_SUBNET}")
    return int(address) - int(LAB_SUBNET.network_address)


def _parse_block(raw: dict[str, Any]) -> BlockConfig:
    block_raw = _section(
        raw,
        "block",
        {
            *DEFAULT_BLOCK_SIZES,
            "address_pool",
            "gap_seconds",
            "port_scan_pause_seconds",
            "browse_seconds",
            "tail_seconds",
        },
    )
    defaults = BlockConfig()
    sizes: dict[str, BlockSize] = {}
    for name, default in DEFAULT_BLOCK_SIZES.items():
        size_raw = _check_keys(
            block_raw.get(name), {"attacks_per_label", "normal_users"}, f"block.{name}"
        )
        sizes[name] = BlockSize(
            attacks_per_label=_int_value(
                size_raw.get("attacks_per_label", default.attacks_per_label),
                f"block.{name}.attacks_per_label",
                minimum=1,
            ),
            normal_users=_int_value(
                size_raw.get("normal_users", default.normal_users),
                f"block.{name}.normal_users",
            ),
        )
    pool_raw = _check_keys(
        block_raw.get("address_pool"), {"first", "last"}, "block.address_pool"
    )
    first = _pool_bound(
        pool_raw.get("first", defaults.address_pool[0]), "block.address_pool.first"
    )
    last = _pool_bound(
        pool_raw.get("last", defaults.address_pool[-1]), "block.address_pool.last"
    )
    if last < first:
        raise ConfigError("block.address_pool.last must not come before first")
    return BlockConfig(
        sizes=sizes,
        address_pool=lab_addresses(first, last),
        gap_seconds=_range_value(
            block_raw.get("gap_seconds", list(defaults.gap_seconds)),
            "block.gap_seconds",
            _seconds_value,
        ),
        port_scan_pause_seconds=_seconds_value(
            block_raw.get("port_scan_pause_seconds", defaults.port_scan_pause_seconds),
            "block.port_scan_pause_seconds",
        ),
        browse_seconds=_range_value(
            block_raw.get("browse_seconds", list(defaults.browse_seconds)),
            "block.browse_seconds",
            lambda value, name: _int_value(value, name, minimum=1),
        ),
        tail_seconds=_seconds_value(
            block_raw.get("tail_seconds", defaults.tail_seconds), "block.tail_seconds"
        ),
    )


def _int_list(value: Any, name: str) -> tuple[int, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{name} must be a non-empty list of integers")
    return tuple(_int_value(item, name, minimum=1) for item in value)


def _resolve_path(value: Any, name: str, config_dir: Path) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{name} must be a non-empty path string")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = config_dir / path
    return Path(os.path.normpath(str(path)))


def _normalize_base_path(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("dvwa.base_path must be a local path like /DVWA")
    base = value.strip()
    while len(base) > 1 and base.endswith("/"):
        base = base[:-1]
    if base == "/":
        return ""  # DVWA at the site root; dvwa_base_url() adds the fixed host.
    if (
        not DVWA_BASE_PATH_RE.fullmatch(base)
        or ".." in base.split("/")
        or any(part in (".", "") for part in base.split("/")[1:])
    ):
        raise ConfigError(
            "dvwa.base_path must be a local path like /DVWA "
            "(no host, scheme, query or '..')"
        )
    return base


def load_config(path: Path | str) -> Config:
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config file {path} is not valid JSON: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a JSON object")
    _reject_forbidden_keys(raw)
    _check_keys(
        raw,
        {
            "end_time",
            "schedule",
            "dvwa",
            "ssh",
            "web",
            "timeouts_minutes",
            "estimated_durations_minutes",
            "output",
            "block",
        },
        "config",
    )
    config_dir = path.resolve().parent

    end_time: datetime | None = None
    end_raw = raw.get("end_time")
    if end_raw is not None:
        if not isinstance(end_raw, str) or not end_raw.strip():
            raise ConfigError("end_time must be a local time string or null")
        text = end_raw.strip()
        if text.endswith("Z") or re.search(r"[+-]\d\d:\d\d$", text):
            raise ConfigError(
                "end_time must be local time without a timezone offset "
                "(the VM's local clock is used)"
            )
        try:
            end_time = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ConfigError(
                f"end_time must look like '2026-12-23 18:00': {exc}"
            ) from exc
        if end_time.tzinfo is not None:
            raise ConfigError("end_time must be local time without a timezone offset")

    sched_raw = _section(
        raw,
        "schedule",
        {
            "sessions_per_label_per_day",
            "min_gap_minutes",
            "max_gap_minutes",
            "start_jitter_minutes",
        },
    )
    per_day = _int_value(
        sched_raw.get("sessions_per_label_per_day", 2),
        "schedule.sessions_per_label_per_day",
        minimum=1,
    )
    if per_day < MIN_SESSIONS_PER_LABEL_PER_DAY:
        raise ConfigError(
            f"schedule.sessions_per_label_per_day must be >= "
            f"{MIN_SESSIONS_PER_LABEL_PER_DAY}"
        )
    min_gap_minutes = _int_value(
        sched_raw.get("min_gap_minutes", MIN_GAP_MINUTES),
        "schedule.min_gap_minutes",
        minimum=1,
    )
    if min_gap_minutes < MIN_GAP_MINUTES:
        raise ConfigError(f"schedule.min_gap_minutes must be >= {MIN_GAP_MINUTES}")
    max_gap_minutes = _int_value(
        sched_raw.get("max_gap_minutes", 110), "schedule.max_gap_minutes", minimum=1
    )
    if max_gap_minutes < min_gap_minutes:
        raise ConfigError(
            "schedule.max_gap_minutes must be >= schedule.min_gap_minutes"
        )
    start_jitter_minutes = _int_value(
        sched_raw.get("start_jitter_minutes", 5),
        "schedule.start_jitter_minutes",
        minimum=0,
    )

    dvwa_raw = _section(raw, "dvwa", {"base_path", "username", "password"})
    base_path = _normalize_base_path(dvwa_raw.get("base_path", "/DVWA"))
    dvwa_username = dvwa_raw.get("username", "admin")
    dvwa_password = dvwa_raw.get("password", "password")
    if not isinstance(dvwa_username, str) or not dvwa_username:
        raise ConfigError("dvwa.username must be a non-empty string")
    if not isinstance(dvwa_password, str) or not dvwa_password:
        raise ConfigError("dvwa.password must be a non-empty string")

    ssh_raw = _section(
        raw,
        "ssh",
        {
            "usernames",
            "wordlist",
            "valid_password",
            "brute_password_min",
            "brute_password_max",
            "slow_password_count",
            "threads",
        },
    )
    usernames_raw = ssh_raw.get(
        "usernames", ["testuser", "admin", "ubuntu", "msfadmin", "pi"]
    )
    if not isinstance(usernames_raw, list) or not usernames_raw:
        raise ConfigError("ssh.usernames must be a non-empty list")
    usernames: list[str] = []
    for name in usernames_raw:
        if not isinstance(name, str) or not USERNAME_RE.fullmatch(name):
            raise ConfigError(f"ssh.usernames contains an invalid name: {name!r}")
        usernames.append(name)
    ssh_wordlist = _resolve_path(
        ssh_raw.get("wordlist", KALI_ROCKYOU), "ssh.wordlist", config_dir
    )
    valid_password = ssh_raw.get("valid_password")
    if valid_password is not None:
        if not isinstance(valid_password, str) or not valid_password:
            raise ConfigError("ssh.valid_password must be a non-empty string or null")
        if any(ch in valid_password for ch in "\r\n"):
            raise ConfigError("ssh.valid_password must be a single line")
    brute_min = _int_value(
        ssh_raw.get("brute_password_min", 15), "ssh.brute_password_min", minimum=1
    )
    brute_max = _int_value(
        ssh_raw.get("brute_password_max", 40), "ssh.brute_password_max", minimum=1
    )
    if brute_max < brute_min:
        raise ConfigError("ssh.brute_password_max must be >= ssh.brute_password_min")
    slow_count = _int_value(
        ssh_raw.get("slow_password_count", 30), "ssh.slow_password_count", minimum=1
    )
    ssh_threads = _int_list(ssh_raw.get("threads", [4, 8, 16]), "ssh.threads")

    web_raw = _section(raw, "web", {"wordlists", "gobuster_wordlist", "threads"})
    web_wordlists_raw = web_raw.get("wordlists", list(KALI_WEB_WORDLISTS))
    if not isinstance(web_wordlists_raw, list) or not web_wordlists_raw:
        raise ConfigError("web.wordlists must be a non-empty list of paths")
    # Configs copied before web.wordlists name one gobuster_wordlist. It joins the
    # list, so those labs still scan with varied wordlists.
    if "gobuster_wordlist" in web_raw:
        web_wordlists_raw = [*web_wordlists_raw, web_raw["gobuster_wordlist"]]
    web_wordlists = tuple(
        dict.fromkeys(
            _resolve_path(value, "web.wordlists", config_dir)
            for value in web_wordlists_raw
        )
    )
    web_threads = _int_list(web_raw.get("threads", [10, 20, 30]), "web.threads")

    timeouts_raw = _section(
        raw, "timeouts_minutes", set(LABELS)
    )
    timeouts_seconds: dict[str, int] = {}
    for label in LABELS:
        minutes = _int_value(
            timeouts_raw.get(label, DEFAULT_SESSION_TIMEOUTS_MINUTES[label]),
            f"timeouts_minutes.{label}",
            minimum=1,
        )
        timeouts_seconds[label] = minutes * 60

    durations_raw = _section(
        raw, "estimated_durations_minutes", set(LABELS)
    )
    estimated_seconds: dict[str, int] = {}
    for label in LABELS:
        minutes = _int_value(
            durations_raw.get(label, DEFAULT_ESTIMATED_DURATIONS_MINUTES[label]),
            f"estimated_durations_minutes.{label}",
            minimum=1,
        )
        estimated_seconds[label] = minutes * 60

    output_raw = _section(
        raw,
        "output",
        {"notes_csv", "jsonl_log", "state_file", "session_log_dir"},
    )
    output = OutputConfig(
        notes_csv=_resolve_path(
            output_raw.get("notes_csv", "notes.csv"), "output.notes_csv", config_dir
        ),
        jsonl_log=_resolve_path(
            output_raw.get("jsonl_log", "sessions.jsonl"),
            "output.jsonl_log",
            config_dir,
        ),
        state_file=_resolve_path(
            output_raw.get("state_file", "state.json"),
            "output.state_file",
            config_dir,
        ),
        session_log_dir=_resolve_path(
            output_raw.get("session_log_dir", "session_logs"),
            "output.session_log_dir",
            config_dir,
        ),
    )

    min_gap_seconds = min_gap_minutes * 60
    max_gap_seconds = max_gap_minutes * 60
    session_count = len(LABELS) * per_day
    day_required = sum(estimated_seconds.values()) * per_day + (
        session_count - 1
    ) * min_gap_seconds
    if day_required > 24 * 60 * 60:
        raise ConfigError(
            "schedule cannot fit "
            f"{session_count} daily sessions with a {min_gap_minutes}-minute gap "
            "into one calendar day; lower the gaps or estimates"
        )

    return Config(
        schedule=ScheduleConfig(
            end_time=end_time,
            sessions_per_label_per_day=per_day,
            min_gap_seconds=min_gap_seconds,
            max_gap_seconds=max_gap_seconds,
            start_jitter_seconds=start_jitter_minutes * 60,
        ),
        dvwa=DvwaConfig(
            base_path=base_path, username=dvwa_username, password=dvwa_password
        ),
        ssh=SshConfig(
            usernames=tuple(usernames),
            wordlist=ssh_wordlist,
            valid_password=valid_password,
            brute_password_min=brute_min,
            brute_password_max=brute_max,
            slow_password_count=slow_count,
            threads=ssh_threads,
        ),
        web=WebConfig(wordlists=web_wordlists, threads=web_threads),
        output=output,
        timeouts_seconds=timeouts_seconds,
        estimated_durations_seconds=estimated_seconds,
        config_dir=config_dir,
        block=_parse_block(raw),
    )


# ---------------------------------------------------------------------------
# Safety guard
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InterfaceAddress:
    name: str
    address: ipaddress.IPv4Address
    prefixlen: int

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.address}/{self.prefixlen}", strict=False)


@dataclass(frozen=True)
class SafetyReport:
    interface: str
    attacker_ip: str
    route_output: str
    reached_by: str
    target_ip: str = TARGET_IP


def _run_ip(argv: Sequence[str]) -> str:
    try:
        result = subprocess.run(
            list(argv),
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SafetyError(f"cannot run {' '.join(argv)}: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise SafetyError(
            f"command failed ({result.returncode}): {' '.join(argv)}: {detail}"
        )
    return result.stdout


def parse_ipv4_interfaces(output: str) -> list[InterfaceAddress]:
    interfaces: list[InterfaceAddress] = []
    pattern = re.compile(
        r"^\d+:\s+([^\s:@]+)(?:@\S+)?\s+inet\s+"
        r"(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})"
    )
    for line in output.splitlines():
        match = pattern.search(line.strip())
        if not match:
            continue
        name, address, prefix = match.groups()
        try:
            interfaces.append(
                InterfaceAddress(
                    name=name,
                    address=ipaddress.IPv4Address(address),
                    prefixlen=int(prefix),
                )
            )
        except ValueError:
            continue
    return interfaces


def parse_route_dev(output: str) -> str | None:
    match = re.search(r"\bdev\s+(\S+)", output)
    return match.group(1) if match else None


def parse_route_src(output: str) -> str | None:
    match = re.search(r"\bsrc\s+(\d{1,3}(?:\.\d{1,3}){3})", output)
    return match.group(1) if match else None


def parse_default_route_devs(output: str) -> set[str]:
    devs: set[str] = set()
    for line in output.splitlines():
        if line.strip().startswith("default"):
            dev = parse_route_dev(line)
            if dev:
                devs.add(dev)
    return devs


def _probe_tcp(source_ip: str, port: int) -> bool:
    try:
        with socket.create_connection(
            (TARGET_IP, port), timeout=3.0, source_address=(source_ip, 0)
        ):
            return True
    except OSError:
        return False


def check_lab_route(runner: Callable[[Sequence[str]], str]) -> tuple[str, str, str]:
    """(interface, attacker address, route output) of the isolated route to the target.

    1. The machine has an IPv4 address inside 192.168.56.0/24.
    2. ``ip route get 192.168.56.102`` leaves through that host-only
       interface (and not through a gateway or the default-route interface).
    """
    interfaces = parse_ipv4_interfaces(
        runner(["ip", "-o", "-4", "addr", "show"])
    )
    lab_interfaces = [i for i in interfaces if i.address in LAB_SUBNET]
    if not lab_interfaces:
        raise SafetyError(
            f"no IPv4 address in {LAB_SUBNET} found; "
            "connect the host-only lab interface (192.168.56.0/24) first"
        )

    route_output = runner(["ip", "route", "get", TARGET_IP])
    route_dev = parse_route_dev(route_output)
    if not route_dev:
        raise SafetyError(
            f"could not determine the outgoing interface for {TARGET_IP} from "
            f"'ip route get': {route_output.strip()!r}"
        )
    if re.search(r"\bvia\s+\S+", route_output):
        raise SafetyError(
            f"route to {TARGET_IP} goes through a gateway "
            f"({route_output.strip()!r}); refusing to leave the lab interface"
        )
    lab_by_name = {i.name: i for i in lab_interfaces}
    if route_dev not in lab_by_name:
        raise SafetyError(
            f"route to {TARGET_IP} leaves through '{route_dev}', not a host-only "
            f"lab interface ({', '.join(sorted(lab_by_name))})"
        )

    default_output = runner(["ip", "-4", "route", "show", "default"])
    default_devs = parse_default_route_devs(default_output)
    if route_dev in default_devs:
        raise SafetyError(
            f"interface '{route_dev}' carries the default route; "
            "refusing to use it as the isolated lab interface"
        )

    route_src = parse_route_src(route_output)
    if route_src is not None:
        try:
            src_addr = ipaddress.IPv4Address(route_src)
        except ValueError as exc:
            raise SafetyError(f"invalid route source address: {route_src}") from exc
        if src_addr not in LAB_SUBNET:
            raise SafetyError(
                f"route source {route_src} is outside {LAB_SUBNET}"
            )
        attacker_ip = route_src
    else:
        attacker_ip = str(lab_by_name[route_dev].address)
    return route_dev, attacker_ip, route_output.strip()


def check_safety(
    *,
    ip_runner: Callable[[Sequence[str]], str] | None = None,
    probe: Callable[[str, int], bool] | None = None,
) -> SafetyReport:
    """Refuse to run unless the attacker and target are isolated in the lab.

    Checks the route with ``check_lab_route``, then that the target answers on
    TCP 22 or 80 over that lab interface.
    """
    prober = probe or _probe_tcp
    interface, attacker_ip, route_output = check_lab_route(ip_runner or _run_ip)
    for port in (22, 80):
        if prober(attacker_ip, port):
            return SafetyReport(
                interface=interface,
                attacker_ip=attacker_ip,
                route_output=route_output,
                reached_by=f"TCP {port}",
            )
    raise SafetyError(
        f"target {TARGET_IP} did not answer on TCP 22 or 80 via "
        f"{attacker_ip}; is the victim VM up?"
    )


# ---------------------------------------------------------------------------
# DVWA login (stdlib HTTP)
# ---------------------------------------------------------------------------


def parse_user_token(page: str) -> str:
    patterns = (
        r"<input\b[^>]*\bname\s*=\s*['\"]user_token['\"][^>]*\bvalue\s*=\s*"
        r"['\"]([^'\"]+)['\"]",
        r"<input\b[^>]*\bvalue\s*=\s*['\"]([^'\"]+)['\"][^>]*\bname\s*=\s*"
        r"['\"]user_token['\"]",
    )
    for pattern in patterns:
        match = re.search(pattern, page, re.IGNORECASE | re.DOTALL)
        if match:
            return html.unescape(match.group(1))
    raise DvwaError("DVWA login page did not contain a user_token field")


def dvwa_base_url(cfg: DvwaConfig) -> str:
    return f"http://{TARGET_IP}{cfg.base_path}"


def _read_response(response: Any) -> str:
    try:
        raw = response.read()
    finally:
        close = getattr(response, "close", None)
        if close is not None:
            close()
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _dvwa_is_low(page: str) -> bool:
    # DVWA renders "<em>Security Level:</em> low", so match on the text alone.
    text = re.sub(r"<[^>]*>", " ", page)
    return re.search(r"Security\s+Level:\s*low\b", text, re.IGNORECASE) is not None


def dvwa_login(
    cfg: DvwaConfig,
    *,
    opener: Any | None = None,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    timeout: float = 10.0,
) -> str:
    """Log in to DVWA, set security to low, and return the Cookie header."""
    base = dvwa_base_url(cfg)
    jar = cookie_jar if cookie_jar is not None else http.cookiejar.CookieJar()
    if opener is None:
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar)
        )

    login_page = _read_response(opener.open(f"{base}/login.php", timeout=timeout))
    token = parse_user_token(login_page)
    form = urllib.parse.urlencode(
        {
            "username": cfg.username,
            "password": cfg.password,
            "Login": "Login",
            "user_token": token,
        }
    ).encode("utf-8")
    login_result = _read_response(
        opener.open(f"{base}/login.php", data=form, timeout=timeout)
    )
    if re.search(r"Login\s+failed", login_result, re.IGNORECASE):
        raise DvwaError("DVWA login failed: check dvwa.username and dvwa.password")

    security_page = _read_response(
        opener.open(f"{base}/security.php", timeout=timeout)
    )
    security_fields: dict[str, str] = {
        "security": "low",
        "seclev": "1",
        "phpids": "0",
    }
    try:
        security_fields["user_token"] = parse_user_token(security_page)
    except DvwaError:
        pass
    security_body = urllib.parse.urlencode(security_fields).encode("utf-8")
    _read_response(
        opener.open(f"{base}/security.php", data=security_body, timeout=timeout)
    )

    index_page = _read_response(opener.open(f"{base}/index.php", timeout=timeout))
    if not _dvwa_is_low(index_page):
        # Older DVWA builds store the level from a GET parameter instead.
        _read_response(
            opener.open(
                f"{base}/security.php?security=low&seclev=1&phpids=0",
                timeout=timeout,
            )
        )
        index_page = _read_response(
            opener.open(f"{base}/index.php", timeout=timeout)
        )
    if not _dvwa_is_low(index_page):
        raise DvwaError("could not set DVWA security level to low")

    cookies = [f"{cookie.name}={cookie.value}" for cookie in jar]
    if not cookies:
        raise DvwaError("DVWA login did not return a session cookie")
    return "; ".join(cookies)


# ---------------------------------------------------------------------------
# Attack command templates (fixed argvs, never a shell)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CommandPlan:
    label: str
    argv: list[str]
    files: dict[Path, str] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)


def _running_as_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def build_port_scan_argv(
    rng: random.Random, *, can_syn_scan: bool = True, pace: Pace = "fast"
) -> list[str]:
    # nmap -sS (SYN scan) needs root; without it nmap quits immediately, which
    # would leave a port_scan row in notes.csv with no scan traffic behind it.
    if pace == "slow":
        # One probe per port, 0.3-0.7 s apart: 1024 ports take about 5-12 minutes.
        return [
            "nmap",
            rng.choice(("-sS", "-sT") if can_syn_scan else ("-sT",)),
            "-p",
            "1-1024",
            "--scan-delay",
            f"{rng.choice((300, 400, 500, 600, 700))}ms",
            "--max-retries",
            "0",
            "--host-timeout",
            "13m",
            "-n",
            TARGET_IP,
        ]
    scan_types = ("-sS", "-sT", "-sV") if can_syn_scan else ("-sT", "-sV")
    scan_type = rng.choice(scan_types)
    timing = rng.choice(("-T2", "-T3", "-T4"))
    if scan_type == "-sS":
        ports = rng.choice(("100", "500", "1000"))
        return [
            "nmap",
            scan_type,
            timing,
            "--top-ports",
            ports,
            "--max-retries",
            rng.choice(("1", "2")),
            "--host-timeout",
            "8m",
            "-n",
            TARGET_IP,
        ]
    if scan_type == "-sT":
        ports = rng.choice(("1-512", "1-1024", "1-2048"))
        return [
            "nmap",
            scan_type,
            timing,
            "-p",
            ports,
            "--max-retries",
            rng.choice(("1", "2")),
            "--host-timeout",
            "8m",
            "-n",
            TARGET_IP,
        ]
    ports = rng.choice(("50", "100", "200"))
    return [
        "nmap",
        scan_type,
        timing,
        "--top-ports",
        ports,
        "--version-light",
        "--max-retries",
        "1",
        "--host-timeout",
        "10m",
        "-n",
        TARGET_IP,
    ]


def sample_wordlist(
    path: Path, count: int, rng: random.Random, *, max_lines: int = 20000
) -> list[str]:
    words: list[str] = []
    try:
        with Path(path).open("r", encoding="utf-8", errors="ignore") as handle:
            for index, line in enumerate(handle):
                if index >= max_lines:
                    break
                word = line.strip()
                if word:
                    words.append(word)
    except OSError as exc:
        raise CommandError(f"cannot read wordlist {path}: {exc}") from exc
    if not words:
        raise CommandError(f"wordlist {path} is empty")
    if len(words) <= count:
        return words
    return rng.sample(words, count)


def _hydra_password_list(
    cfg: SshConfig,
    rng: random.Random,
    *,
    count: int,
    append_valid: bool,
) -> tuple[list[str], bool]:
    valid = cfg.valid_password
    words = sample_wordlist(cfg.wordlist, count, rng)
    if valid is not None:
        words = [word for word in words if word != valid]
    included_valid = bool(append_valid and valid is not None)
    if included_valid:
        words.append(valid)
        return words, True
    return words[:count], False


def _hydra_argv(
    username: str,
    password_file: str,
    *,
    threads: int,
    wait_seconds: int = 0,
    stop_on_success: bool = True,
    username_file: str | None = None,
) -> list[str]:
    login = ["-L", username_file] if username_file else ["-l", username]
    argv = ["hydra", "-I", *login, "-P", password_file, "-t", str(threads)]
    if wait_seconds:
        argv.extend(["-W", str(wait_seconds)])
    if stop_on_success:
        argv.append("-f")
    argv.extend(["-V", f"ssh://{TARGET_IP}"])
    return argv


def _slow_brute_force_pacing(rng: random.Random) -> tuple[int, int]:
    """(wait seconds, password count) for a 5-6 minute run plus sshd's own delay."""
    wait = rng.choice((2, 3))
    return wait, -(-rng.randint(300, 360) // wait)


def _brute_force_usernames(cfg: SshConfig, rng: random.Random) -> list[str]:
    """One username, or in about half the runs several, as real attackers try."""
    if len(cfg.usernames) < 2 or rng.random() < 0.5:
        return [rng.choice(cfg.usernames)]
    return rng.sample(cfg.usernames, rng.randint(2, len(cfg.usernames)))


def build_brute_force_plan(
    cfg: Config,
    rng: random.Random,
    work_dir: Path,
    *,
    dry_run: bool = False,
    pace: Pace = "fast",
) -> CommandPlan:
    usernames = _brute_force_usernames(cfg.ssh, rng)
    threads = rng.choice(cfg.ssh.threads)
    include_valid_roll = rng.random() < 0.5
    wait, slow_count = 0, 0
    if pace == "slow":
        threads = 1
        wait, slow_count = _slow_brute_force_pacing(rng)
    password_file = work_dir / "brute_force_passwords.txt"
    username_file = work_dir / "brute_force_usernames.txt"
    several = len(usernames) > 1
    argv = _hydra_argv(
        usernames[0],
        str(password_file),
        threads=threads,
        wait_seconds=wait,
        username_file=str(username_file) if several else None,
    )
    if dry_run:
        return CommandPlan(
            label="brute_force",
            argv=argv,
            files={},
            extra={
                "usernames": usernames,
                "threads": threads,
                "include_valid_password": bool(
                    include_valid_roll and cfg.ssh.valid_password is not None
                ),
                "dry_run": True,
            },
        )
    attempts = slow_count or rng.randint(
        cfg.ssh.brute_password_min, cfg.ssh.brute_password_max
    )
    # Hydra tries every password for every username, so split the attempts.
    words, included_valid = _hydra_password_list(
        cfg.ssh,
        rng,
        count=-(-attempts // len(usernames)),
        append_valid=include_valid_roll,
    )
    files = {password_file: "\n".join(words) + "\n"}
    if several:
        files[username_file] = "\n".join(usernames) + "\n"
    return CommandPlan(
        label="brute_force",
        argv=argv,
        files=files,
        extra={
            "usernames": usernames,
            "threads": threads,
            "include_valid_password": included_valid,
            "password_count": len(words),
        },
    )


def build_slow_brute_force_plan(
    cfg: Config, rng: random.Random, work_dir: Path, *, dry_run: bool = False
) -> CommandPlan:
    username = rng.choice(cfg.ssh.usernames)
    if dry_run:
        password_file = work_dir / "slow_brute_force_passwords.txt"
        return CommandPlan(
            label="slow_brute_force",
            argv=_hydra_argv(
                username,
                str(password_file),
                threads=1,
                wait_seconds=60,
                stop_on_success=False,
            ),
            files={},
            extra={"username": username, "dry_run": True},
        )
    words, _ = _hydra_password_list(
        cfg.ssh, rng, count=cfg.ssh.slow_password_count, append_valid=False
    )
    password_file = work_dir / "slow_brute_force_passwords.txt"
    return CommandPlan(
        label="slow_brute_force",
        argv=_hydra_argv(
            username,
            str(password_file),
            threads=1,
            wait_seconds=60,
            stop_on_success=False,
        ),
        files={password_file: "\n".join(words) + "\n"},
        extra={"username": username, "password_count": len(words)},
    )


def build_sql_injection_argv(
    cfg: Config,
    rng: random.Random,
    dvwa_cookie: str,
    work_dir: Path,
    *,
    pace: Pace = "fast",
) -> list[str]:
    base = dvwa_base_url(cfg.dvwa)
    target_url = f"{base}/vulnerabilities/sqli/?id=1&Submit=Submit"
    level = rng.randint(1, 3)
    risk = rng.randint(1, 2)
    threads = 1 if pace == "slow" else rng.randint(2, 5)
    timeout = rng.choice((10, 15, 20))
    retries = rng.randint(1, 2)
    output_dir = work_dir / "sqlmap"
    # A few seconds between requests stretches sqlmap's ~100 requests to 5+ minutes.
    delay = [f"--delay={rng.choice((3, 4, 5))}"] if pace == "slow" else []
    return [
        "sqlmap",
        "-u",
        target_url,
        f"--cookie={dvwa_cookie}",
        "--batch",
        "--random-agent",
        f"--level={level}",
        f"--risk={risk}",
        f"--threads={threads}",
        *delay,
        f"--timeout={timeout}",
        f"--retries={retries}",
        "--flush-session",
        f"--output-dir={output_dir}",
    ]


# How often each web scanner is picked when installed; nikto finds no paths, so it
# is the rare pick. No dirb: Kali's 2.22 crashed after 2 requests in every lab run.
WEB_SCAN_TOOLS = {"gobuster": 3, "ffuf": 3, "nikto": 1}
WEB_SCAN_EXTENSIONS = ("php", "txt", "bak", "html", "old", "zip")
BROWSER_USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Safari/605.1.15",
)


@dataclass(frozen=True)
class PathScan:
    """One web_scan session's settings for a wordlist scanner."""

    words_file: Path
    threads: int
    timeout: int
    delay_ms: int  # 0 runs at full speed
    extensions: tuple[str, ...]
    user_agent: str | None


def _gobuster_argv(url: str, scan: PathScan) -> list[str]:
    argv = ["gobuster", "dir", "-u", url, "-w", str(scan.words_file)]
    argv += ["-t", str(scan.threads), "--timeout", f"{scan.timeout}s", "-q"]
    if scan.delay_ms:
        argv += ["--delay", f"{scan.delay_ms}ms"]
    if scan.extensions:
        argv += ["-x", ",".join(scan.extensions)]
    if scan.user_agent:
        argv += ["-a", scan.user_agent]
    return argv


def _ffuf_argv(url: str, scan: PathScan) -> list[str]:
    argv = ["ffuf", "-u", f"{url}FUZZ", "-w", str(scan.words_file)]
    argv += ["-t", str(scan.threads), "-timeout", str(scan.timeout)]
    if scan.delay_ms:
        argv += ["-p", f"{scan.delay_ms / 1000:g}"]
    if scan.extensions:
        argv += ["-e", ",".join(f".{ext}" for ext in scan.extensions)]
    if scan.user_agent:
        argv += ["-H", f"User-Agent: {scan.user_agent}"]
    return [*argv, "-s", "-noninteractive"]


PATH_SCANNERS = {"gobuster": _gobuster_argv, "ffuf": _ffuf_argv}


def _nikto_argv(
    url: str, rng: random.Random, pace: Pace, user_agent: str | None
) -> list[str]:
    tuning = rng.choice(("123bde", "123456789", "x", "b"))
    # -maxtime ends even a full-tuning fast run before the 15-minute timeout.
    pause = ["-Pause", "1"] if pace == "slow" else []
    maxtime = ["-maxtime", f"{rng.choice((480, 600, 720))}s"]
    agent = ["-useragent", user_agent] if user_agent else []
    return [
        "nikto", "-h", url, "-Tuning", tuning, *pause, *maxtime, *agent, "-nointeractive"
    ]


def usable_web_wordlists(cfg: WebConfig) -> list[Path]:
    return [
        path
        for path in cfg.wordlists
        if path.is_file() and os.access(path, os.R_OK) and path.stat().st_size > 0
    ]


def web_scan_problem(cfg: WebConfig, installed: Sequence[str]) -> str | None:
    if not installed:
        return "web scanner not found on PATH: install gobuster, ffuf or nikto"
    if "nikto" not in installed and not usable_web_wordlists(cfg):
        return "no web wordlist found (web.wordlists): " + ", ".join(
            str(path) for path in cfg.wordlists
        )
    return None


def build_web_scan_plan(
    cfg: Config,
    rng: random.Random,
    work_dir: Path,
    *,
    which: Callable[[str], str | None] | None = None,
    dry_run: bool = False,
    pace: Pace = "fast",
) -> CommandPlan:
    lookup = which or shutil.which
    installed = [tool for tool in WEB_SCAN_TOOLS if lookup(tool) is not None]
    wordlists = usable_web_wordlists(cfg.web)
    if dry_run:  # a dry run prints a plan even where nothing is installed
        installed = installed or list(WEB_SCAN_TOOLS)
        wordlists = wordlists or list(cfg.web.wordlists)
    elif problem := web_scan_problem(cfg.web, installed):
        raise CommandError(problem)
    tools = [tool for tool in installed if tool == "nikto" or wordlists]
    tool = rng.choices(tools, weights=[WEB_SCAN_TOOLS[tool] for tool in tools])[0]
    url = f"http://{TARGET_IP}/"
    user_agent = rng.choice(BROWSER_USER_AGENTS) if rng.random() < 0.3 else None
    if tool == "nikto":
        return CommandPlan(
            label="web_scan",
            argv=_nikto_argv(url, rng, pace, user_agent),
            extra={"tool": tool},
        )

    source = rng.choice(wordlists)
    extensions = (
        tuple(rng.sample(WEB_SCAN_EXTENSIONS, rng.randint(1, 3)))
        if rng.random() < 0.4
        else ()
    )
    # Each path is tried bare and with every extension.
    per_path = 1 + len(extensions)
    # A slow scan is one thread sending 1,500-3,000 requests over 5-8 minutes.
    # A short wordlist gets longer gaps between requests, up to 1 s.
    slow = pace == "slow"
    count = -(-rng.randint(1500, 3000) // per_path) if slow else rng.randint(500, 3000)
    words = [] if dry_run else sample_wordlist(source, count, rng, max_lines=100_000)
    # dirbuster's lists open with "#" comment lines, which are not paths.
    words = [word for word in words if not word.startswith("#")]
    requests = (len(words) or count) * per_path
    words_file = work_dir / "web_scan_paths.txt"
    scan = PathScan(
        words_file=words_file,
        threads=1 if slow else rng.choice(cfg.web.threads),
        timeout=rng.choice((5, 10, 15)),
        delay_ms=min(1000, round(rng.randint(300, 480) * 1000 / requests)) if slow else 0,
        extensions=extensions,
        user_agent=user_agent,
    )
    return CommandPlan(
        label="web_scan",
        argv=PATH_SCANNERS[tool](url, scan),
        files={} if dry_run else {words_file: "\n".join(words) + "\n"},
        extra={"tool": tool, "wordlist": str(source), "path_count": len(words) or count},
    )


def build_command_plan(
    label: str,
    cfg: Config,
    rng: random.Random,
    work_dir: Path,
    *,
    dvwa_cookie: str | None = None,
    dry_run: bool = False,
    which: Callable[[str], str | None] | None = None,
    pace: Pace = "fast",
) -> CommandPlan:
    if label not in LABELS:
        raise CommandError(f"unknown attack label: {label}")
    if label not in PACED_LABELS:
        pace = "slow"
    if label == "port_scan":
        plan = CommandPlan(
            label=label,
            argv=build_port_scan_argv(
                rng, can_syn_scan=_running_as_root(), pace=pace
            ),
        )
    elif label == "brute_force":
        plan = build_brute_force_plan(
            cfg, rng, work_dir, dry_run=dry_run, pace=pace
        )
    elif label == "slow_brute_force":
        plan = build_slow_brute_force_plan(cfg, rng, work_dir, dry_run=dry_run)
    elif label == "sql_injection":
        cookie = dvwa_cookie
        if cookie is None:
            if not dry_run:
                raise CommandError(
                    "sql_injection needs a DVWA session cookie from dvwa_login()"
                )
            cookie = "PHPSESSID=<session>"
        plan = CommandPlan(
            label=label,
            argv=build_sql_injection_argv(cfg, rng, cookie, work_dir, pace=pace),
        )
    else:
        plan = build_web_scan_plan(
            cfg, rng, work_dir, which=which, dry_run=dry_run, pace=pace
        )
    return replace(plan, extra={**plan.extra, "pace": pace})


def validate_environment(
    cfg: Config,
    *,
    which: Callable[[str], str | None] | None = None,
    block: bool = False,
) -> list[str]:
    lookup = which or shutil.which
    problems: list[str] = []
    for tool in ("nmap", "hydra", "sqlmap"):
        if lookup(tool) is None:
            problems.append(f"required tool not found on PATH: {tool}")
    web_problem = web_scan_problem(
        cfg.web, [tool for tool in WEB_SCAN_TOOLS if lookup(tool) is not None]
    )
    if web_problem:
        problems.append(web_problem)
    path = cfg.ssh.wordlist
    if not path.is_file():
        problems.append(f"wordlist not found (ssh.wordlist): {path}")
    elif not os.access(path, os.R_OK):
        problems.append(f"wordlist not readable (ssh.wordlist): {path}")
    elif path.stat().st_size == 0:
        problems.append(f"wordlist is empty (ssh.wordlist): {path}")
    if block:
        packages = {
            "ip": "iproute2",
            "ping": "iputils-ping",
            "curl": "curl",
            "sshpass": "sshpass",
        }
        for tool, package in packages.items():
            if lookup(tool) is None:
                problems.append(
                    f"block mode needs {tool} on PATH: sudo apt install -y {package}"
                )
        if cfg.ssh.valid_password is None:
            problems.append(
                "block mode needs ssh.valid_password (the testuser lab password) "
                "for the normal users' SSH logins: set it in the config"
            )
    return problems


def parse_hydra_success(output: str) -> tuple[str, str] | None:
    match = HYDRA_SUCCESS_RE.search(output)
    if not match:
        return None
    return match.group(1), match.group(2)


# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NextSession:
    label: str
    start_at: datetime
    infeasible: bool = False
    pace: Pace = "fast"


def _empty_state() -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "days": {},
        "last_end_epoch": None,
        "last_end": None,
        "sessions_recorded": 0,
    }


def load_state(path: Path | str) -> dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return _empty_state()
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StateError(f"cannot read state file {path}: {exc}") from exc
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
        raise StateError(f"unsupported state file version in {path}")
    if not isinstance(state.get("days"), dict):
        raise StateError(f"invalid days map in state file {path}")
    if not isinstance(state.get(ADDRESS_STATE_KEY, {}), dict):
        raise StateError(f"invalid {ADDRESS_STATE_KEY} map in state file {path}")
    return state


def save_state(path: Path | str, state: dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def record_session(
    state: dict[str, Any], label: str, start: datetime, end: datetime
) -> None:
    days = state.setdefault("days", {})
    day_key = start.date().isoformat()
    counts = days.setdefault(day_key, {})
    counts[label] = counts.get(label, 0) + 1
    state["last_end_epoch"] = end.timestamp()
    state["last_end"] = end.astimezone().isoformat(timespec="seconds")
    state["sessions_recorded"] = int(state.get("sessions_recorded", 0)) + 1
    if len(days) > 14:
        for old_key in sorted(days)[:-14]:
            del days[old_key]


class LabScheduler:
    """Chooses the next label, start time and gap from persisted state."""

    def __init__(self, cfg: Config, state: dict[str, Any], rng: random.Random):
        self.cfg = cfg
        self.state = state
        self.rng = rng

    def counts_for(self, day: date) -> dict[str, int]:
        return dict(self.state.get("days", {}).get(day.isoformat(), {}))

    def remaining_labels(self, day: date) -> list[str]:
        counts = self.counts_for(day)
        remaining: list[str] = []
        for label in LABELS:
            needed = (
                self.cfg.schedule.sessions_per_label_per_day - counts.get(label, 0)
            )
            remaining.extend([label] * max(0, needed))
        return remaining

    def last_end(self) -> datetime | None:
        epoch = self.state.get("last_end_epoch")
        if epoch is None:
            return None
        return datetime.fromtimestamp(float(epoch))

    def next_session(self, now: datetime) -> NextSession | None:
        day = now.date()
        remaining = self.remaining_labels(day)
        if not remaining:
            return None
        label = self.rng.choice(remaining)
        # A label's first session of the day is fast, its second slow.
        pace: Pace = "slow" if self.counts_for(day).get(label, 0) % 2 else "fast"
        sched = self.cfg.schedule
        min_gap = timedelta(seconds=sched.min_gap_seconds)
        max_gap = timedelta(seconds=sched.max_gap_seconds)
        midnight = datetime.combine(day + timedelta(days=1), dt_time.min)
        total_needed = timedelta(
            seconds=sum(
                self.cfg.estimated_durations_seconds[item] for item in remaining
            )
            + (len(remaining) - 1) * sched.min_gap_seconds
        )
        last_end = self.last_end()
        if last_end is None:
            jitter = timedelta(
                seconds=self.rng.uniform(0, sched.start_jitter_seconds)
            )
            start_at = now + jitter
            infeasible = start_at + total_needed > midnight
            if infeasible:
                start_at = now
            return NextSession(
                label=label, start_at=start_at, infeasible=infeasible, pace=pace
            )

        earliest = max(now, last_end + min_gap)
        if earliest + total_needed > midnight:
            return NextSession(
                label=label, start_at=earliest, infeasible=True, pace=pace
            )
        latest_start = midnight - total_needed
        allowed_gap = (latest_start - last_end).total_seconds()
        effective_max = max(
            float(sched.min_gap_seconds),
            min(float(sched.max_gap_seconds), allowed_gap),
        )
        if effective_max > sched.min_gap_seconds:
            gap_seconds = self.rng.uniform(
                float(sched.min_gap_seconds), effective_max
            )
        else:
            gap_seconds = float(sched.min_gap_seconds)
        start_at = last_end + timedelta(seconds=gap_seconds)
        if start_at < now:
            # The gap already elapsed (a new day after midnight, or a resume):
            # start like a fresh run, with jitter, so days never begin at 00:00:00.
            slack = (latest_start - now).total_seconds()
            start_at = now + timedelta(
                seconds=self.rng.uniform(0, min(sched.start_jitter_seconds, slack))
            )
        return NextSession(label=label, start_at=start_at, pace=pace)


# ---------------------------------------------------------------------------
# notes.csv, sessions.jsonl, state persistence
# ---------------------------------------------------------------------------


def format_csv_time(value: datetime) -> str:
    return value.strftime(CSV_TIME_FORMAT)


def format_json_time(value: datetime) -> str:
    return value.astimezone().isoformat(timespec="seconds")


def append_csv_row(
    path: Path | str,
    *,
    start: datetime,
    end: datetime,
    from_ip: str,
    label: str,
    tool_and_command: str,
    notes: str,
) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    needs_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        if needs_header:
            writer.writerow(CSV_HEADER)
        writer.writerow(
            [
                format_csv_time(start),
                format_csv_time(end),
                from_ip,
                label,
                tool_and_command,
                notes,
            ]
        )
        handle.flush()
        os.fsync(handle.fileno())


def append_jsonl(path: Path | str, record: dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


# ---------------------------------------------------------------------------
# Session execution
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChildResult:
    exit_code: int | None
    status: str  # completed | timeout | stopped | error
    error: str | None
    end: datetime
    log_path: Path


def build_notes(
    label: str,
    *,
    status: str,
    exit_code: int | None,
    error: str | None = None,
    output_text: str = "",
    extra: dict[str, Any] | None = None,
    timeout_seconds: int | None = None,
) -> str:
    parts: list[str] = []
    if label in PACED_LABELS and extra and extra.get("pace") == "slow":
        parts.append("slow run")
    if status == "stopped":
        parts.append("stopped early")
    if status == "timeout":
        if timeout_seconds is not None:
            parts.append(f"timeout after {timeout_seconds}s (killed)")
        else:
            parts.append("timeout (killed)")
    if status == "error" and error:
        parts.append(f"error: {error}")
    if exit_code is not None:
        parts.append(f"exit code {exit_code}")
    if label in ("brute_force", "slow_brute_force") and status in (
        "completed",
        "timeout",
        "stopped",
    ):
        found = parse_hydra_success(output_text)
        if found:
            parts.append(f"password found: {found[0]}")
        else:
            parts.append("no password found")
            if (
                label == "brute_force"
                and extra
                and extra.get("include_valid_password")
            ):
                parts.append("expected test password was not reached")
    if not parts:
        parts.append("completed")
    return "; ".join(parts)


def terminate_process(proc: Any, *, grace: float = 5.0) -> None:
    try:
        proc.terminate()
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass


class LabRunner:
    def __init__(
        self,
        cfg: Config,
        state: dict[str, Any],
        rng: random.Random,
        *,
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        stop_event: threading.Event | None = None,
        popen: Callable[..., Any] | None = None,
        safety_checker: Callable[[], SafetyReport] | None = None,
        which: Callable[[str], str | None] | None = None,
        log: Callable[[str], None] | None = None,
    ):
        self.cfg = cfg
        self.state = state
        self.rng = rng
        self.clock = clock or datetime.now
        self.monotonic = monotonic or time.monotonic
        self.stop_event = stop_event or threading.Event()
        self.popen = popen or subprocess.Popen
        self.safety_checker = safety_checker or (lambda: check_safety())
        self.which = which or shutil.which
        self.log = log or (lambda message: print(message, file=sys.stderr))
        self.scheduler = LabScheduler(cfg, state, rng)

    def _wait_until(
        self, target: datetime, end_time: datetime | None = None
    ) -> bool:
        while True:
            if self.stop_event.is_set():
                return False
            now = self.clock()
            if end_time is not None and now >= end_time:
                return True
            remaining = (target - now).total_seconds()
            if remaining <= 0:
                return True
            self.stop_event.wait(min(remaining, 0.5))

    def _execute_plan(
        self, plan: CommandPlan, work_dir: Path
    ) -> tuple[ChildResult, str]:
        log_path = work_dir / f"{plan.label}.log"
        timeout_seconds = self.cfg.timeouts_seconds[plan.label]
        with log_path.open("wb") as log_handle:
            header = (
                f"# label={plan.label} started={format_json_time(self.clock())} "
                f"argv={shlex.join(plan.argv)}\n"
            )
            log_handle.write(header.encode("utf-8"))
            log_handle.flush()
            try:
                proc = self.popen(
                    plan.argv,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    cwd=str(work_dir),
                )
            except OSError as exc:
                return (
                    ChildResult(
                        exit_code=None,
                        status="error",
                        error=str(exc),
                        end=self.clock(),
                        log_path=log_path,
                    ),
                    "",
                )
            deadline = self.monotonic() + timeout_seconds
            status = "completed"
            while proc.poll() is None:
                if self.stop_event.is_set():
                    status = "stopped"
                    terminate_process(proc)
                    break
                if self.monotonic() >= deadline:
                    status = "timeout"
                    terminate_process(proc)
                    break
                self.stop_event.wait(0.2)
            exit_code = proc.wait()
        output_text = log_path.read_text(encoding="utf-8", errors="replace")
        return (
            ChildResult(
                exit_code=exit_code,
                status=status,
                error=None,
                end=self.clock(),
                log_path=log_path,
            ),
            output_text,
        )

    def _finalize(
        self,
        *,
        label: str,
        start: datetime,
        end: datetime,
        argv: list[str],
        exit_code: int | None,
        status: str,
        notes: str,
        log_path: Path | None,
        extra: dict[str, Any],
        from_ip: str,
    ) -> dict[str, Any]:
        tool_and_command = shlex.join(argv)
        append_csv_row(
            self.cfg.output.notes_csv,
            start=start,
            end=end,
            from_ip=from_ip,
            label=label,
            tool_and_command=tool_and_command,
            notes=notes,
        )
        record = {
            "label": label,
            "start": format_json_time(start),
            "end": format_json_time(end),
            "start_epoch": round(start.timestamp(), 3),
            "end_epoch": round(end.timestamp(), 3),
            "duration_seconds": round((end - start).total_seconds(), 3),
            "from_ip": from_ip,
            "target_ip": TARGET_IP,
            "argv": list(argv),
            "exit_code": exit_code,
            "status": status,
            "timed_out": status == "timeout",
            "stopped": status == "stopped",
            "notes": notes,
            "log_file": str(log_path) if log_path is not None else None,
            "extra": extra,
        }
        append_jsonl(self.cfg.output.jsonl_log, record)
        record_session(self.state, label, start, end)
        save_state(self.cfg.output.state_file, self.state)
        return record

    def _run_session(
        self,
        label: str,
        report: SafetyReport,
        pace: Pace = "fast",
        *,
        netns: str | None = None,
        start: datetime | None = None,
    ) -> dict[str, Any]:
        start = start or self.clock()
        work_dir = self.cfg.output.session_log_dir / (
            f"{start:%Y%m%d-%H%M%S}-{label}"
            + (f"-{report.attacker_ip}" if netns else "")
        )
        plan: CommandPlan | None = None
        try:
            # The DVWA login stays in the root namespace: its cookie is not tied to
            # an address.
            cookie = (
                dvwa_login(self.cfg.dvwa) if label == "sql_injection" else None
            )
            plan = build_command_plan(
                label,
                self.cfg,
                self.rng,
                work_dir,
                dvwa_cookie=cookie,
                which=self.which,
                pace=pace,
            )
            work_dir.mkdir(parents=True, exist_ok=True)
            for file_path, content in plan.files.items():
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text(content, encoding="utf-8")
        except Exception as exc:  # preparation failure still gets an honest row
            end = self.clock()
            notes = build_notes(
                label, status="error", exit_code=None, error=str(exc)
            )
            return self._finalize(
                label=label,
                start=start,
                end=end,
                argv=plan.argv if plan is not None else [],
                exit_code=None,
                status="error",
                notes=notes,
                log_path=None,
                extra=plan.extra if plan is not None else {},
                from_ip=report.attacker_ip,
            )

        run_plan = (
            replace(plan, argv=["ip", "netns", "exec", netns, *plan.argv])
            if netns
            else plan
        )
        result, output_text = self._execute_plan(run_plan, work_dir)
        notes = build_notes(
            label,
            status=result.status,
            exit_code=result.exit_code,
            error=result.error,
            output_text=output_text,
            extra=plan.extra,
            timeout_seconds=self.cfg.timeouts_seconds[label],
        )
        return self._finalize(
            label=label,
            start=start,
            end=result.end,
            argv=plan.argv,
            exit_code=result.exit_code,
            status=result.status,
            notes=notes,
            log_path=result.log_path,
            extra=plan.extra,
            from_ip=report.attacker_ip,
        )

    def run_once(self, label: str, pace: Pace = "fast") -> dict[str, Any]:
        report = self.safety_checker()
        return self._run_session(label, report, pace)

    def run(self, end_time: datetime | None = None) -> int:
        if self.stop_event.is_set():
            return 130
        if end_time is not None and self.clock() >= end_time:
            print(
                f"error: end_time {format_csv_time(end_time)} is already in the past; "
                "nothing was run. Set a later end_time in the config",
                file=sys.stderr,
            )
            return 1
        try:
            self.safety_checker()
        except SafetyError as exc:
            print(f"error: safety check failed: {exc}", file=sys.stderr)
            return 1
        while not self.stop_event.is_set():
            now = self.clock()
            if end_time is not None and now >= end_time:
                return 0
            nxt = self.scheduler.next_session(now)
            if nxt is None:
                next_midnight = datetime.combine(
                    now.date() + timedelta(days=1), dt_time.min
                )
                wake = (
                    min(next_midnight, end_time)
                    if end_time is not None
                    else next_midnight
                )
                if not self._wait_until(wake, end_time):
                    break
                continue
            if nxt.infeasible:
                self.log(
                    f"warning: not enough time left today to fit every remaining "
                    f"session before midnight; next {nxt.label} at "
                    f"{format_csv_time(nxt.start_at)}"
                )
            if end_time is not None and nxt.start_at >= end_time:
                return 0
            if not self._wait_until(nxt.start_at, end_time):
                break
            if self.stop_event.is_set():
                break
            now = self.clock()
            if end_time is not None and now >= end_time:
                return 0
            if now.date() != nxt.start_at.date():
                continue
            try:
                report = self.safety_checker()
            except SafetyError as exc:
                # Mid-run (e.g. the victim VM is rebooting): skip this slot and
                # retry later instead of ending a multi-day unattended run.
                # Nothing is executed and no notes row is written.
                retry_at = now + timedelta(seconds=SAFETY_RETRY_SECONDS)
                self.log(
                    f"warning: safety check failed, nothing was run: {exc}; "
                    f"retrying at {format_csv_time(retry_at)}"
                )
                if not self._wait_until(retry_at, end_time):
                    break
                continue
            if self.stop_event.is_set():
                break
            self._run_session(nxt.label, report, nxt.pace)
        return 130 if self.stop_event.is_set() else 0


# ---------------------------------------------------------------------------
# Block mode: many sessions at once, each from its own lab address
# ---------------------------------------------------------------------------

NORMAL_LABEL = "normal"
LAB_USER = "testuser"
Block = Literal["train", "test"]
BLOCKS: tuple[Block, ...] = ("train", "test")
LANE_WIDTHS = {
    "port_scan": 1,
    "brute_force": 1,
    "slow_brute_force": 4,
    "sql_injection": 1,
    "web_scan": 1,
}
# sshd's MaxStartups 10 is shared by the slow_brute_force lanes, brute_force and
# the normal users' admin logins.
BLOCK_BRUTE_FORCE_MAX_THREADS = 4
ADDRESS_STATE_KEY = "address_last_end_epoch"
# lab export labels an attack's address until 60 min after it ends, and the backend's
# per-IP profile looks back up to 65 min, so the next person on an address starts clean.
ADDRESS_REUSE_SECONDS = 70 * 60
FAST_SHARE = 0.4
SSH_ADMIN_SHARE = 0.4
TRIES_HTTPS_SHARE = 0.3
STAYS_ALL_BLOCK_SHARE = 0.3
# In the Lab 1 check, 1 s pauses and up to 22% missing pages gave 23 of 36 normal
# addresses a rule score of 40 or more: they browsed like bots, not people.
THINK_SECONDS = (5.0, 60.0)
PAGE_POOL_SIZES = (4, 200)
MAX_MISS_RATE = 0.05
MAX_TYPO_RATE = 0.6
STAY_SECONDS = (5 * 60.0, 60 * 60.0)
VISIT_SECONDS = (60.0, 20 * 60.0)
BREAK_SECONDS = (30.0, 12 * 60.0)
AWAY_SECONDS = (20 * 60.0, 90 * 60.0)
HTTPS_VISIT_SHARE = 0.3
ADMIN_VISIT_SHARE = 0.6
WRONG_PASSWORD_GAP_SECONDS = (3.0, 12.0)
WRONG_NAMES = ("testuser", "ubuntu", "admin")
DVWA_PAGES = (
    "/",
    "/login.php",
    "/index.php",
    "/about.php",
    "/instructions.php",
    "/security.php",
    "/vulnerabilities/brute/",
    "/vulnerabilities/exec/",
    "/vulnerabilities/csrf/",
    "/vulnerabilities/upload/",
    "/vulnerabilities/captcha/",
    "/vulnerabilities/sqli/",
    "/vulnerabilities/sqli_blind/",
    "/vulnerabilities/weak_id/",
    "/vulnerabilities/xss_d/",
    "/vulnerabilities/xss_r/",
    "/vulnerabilities/xss_s/",
    "/vulnerabilities/csp/",
    "/vulnerabilities/javascript/",
)
OLD_LINKS = ("/blog/", "/old/index.html", "/news.php", "/contact.php")
VISITOR_NAMES = (
    "sara", "omar", "lina", "youssef", "mona", "karim", "nour", "hassan",
    "ali", "fatma", "ahmed", "salma", "mostafa", "hana", "tarek", "yara",
    "khaled", "dina", "amr", "laila", "ziad", "rana", "adam", "maya",
)
NETNS_RE = re.compile(r"cl-\d{1,3}")
LINK_RE = re.compile(r"clv\d{1,3}")


@dataclass(frozen=True)
class UserHabits:
    """How one person browses, drawn once per person."""

    think_seconds: float
    page_pool: tuple[str, ...]
    miss_rate: float
    ssh_admin: bool
    typo_rate: float
    wrong_names: int
    tries_https: bool
    stay_seconds: float | None


@dataclass(frozen=True)
class PlannedSession:
    label: str  # an attack label, or "normal" for a normal user
    pace: Pace  # "slow" for normal users (unused)
    address: str
    browse_seconds: int  # attacks: browse this long before attacking (0 = none)
    habits: UserHabits | None  # normal users and browsing attackers


def page_universe(base_path: str) -> tuple[str, ...]:
    """200 distinct DVWA paths: the pages plus SQLi and XSS form results."""
    ids = range(1, PAGE_POOL_SIZES[1] - len(DVWA_PAGES) - len(VISITOR_NAMES) + 1)
    forms = [f"/vulnerabilities/sqli/?id={n}&Submit=Submit" for n in ids]
    forms += [f"/vulnerabilities/xss_r/?name={name}" for name in VISITOR_NAMES]
    return tuple(base_path + page for page in (*DVWA_PAGES, *forms))


def _log_uniform(rng: random.Random, low: float, high: float) -> float:
    return math.exp(rng.uniform(math.log(low), math.log(high)))


def draw_habits(
    rng: random.Random,
    pages: Sequence[str],
    *,
    ssh_admin: bool = False,
    tries_https: bool = False,
    stays_all_block: bool = True,
) -> UserHabits:
    return UserHabits(
        think_seconds=_log_uniform(rng, *THINK_SECONDS),
        page_pool=tuple(rng.sample(pages, round(_log_uniform(rng, *PAGE_POOL_SIZES)))),
        miss_rate=rng.uniform(0, MAX_MISS_RATE),
        ssh_admin=ssh_admin,
        typo_rate=rng.uniform(0, MAX_TYPO_RATE),
        wrong_names=rng.randint(1, len(WRONG_NAMES)),
        tries_https=tries_https,
        stay_seconds=None if stays_all_block else rng.uniform(*STAY_SECONDS),
    )


def available_addresses(
    pool: Sequence[str], last_end: dict[str, float], now_epoch: float
) -> list[str]:
    """Never-used pool addresses first, then those idle for 70 min, longest idle first."""
    rested = [
        address
        for address in pool
        if address in last_end
        and now_epoch - last_end[address] >= ADDRESS_REUSE_SECONDS
    ]
    return [address for address in pool if address not in last_end] + sorted(
        rested, key=last_end.__getitem__
    )


def plan_block(
    block: Block, cfg: Config, rng: random.Random, free_addresses: Sequence[str]
) -> list[PlannedSession]:
    """Every session of a block on its own address. All random draws happen here."""
    size = cfg.block.sizes[block]
    needed = size.attacks_per_label * len(LABELS) + size.normal_users
    if len(free_addresses) < needed:
        raise ConfigError(
            f"block {block} needs {needed} addresses but only {len(free_addresses)} "
            f"in block.address_pool are free: {needed - len(free_addresses)} missing. "
            "Widen block.address_pool or wait until addresses used in the last "
            "70 minutes are free again"
        )
    addresses = list(free_addresses[:needed])
    rng.shuffle(addresses)
    pages = page_universe(cfg.dvwa.base_path)
    sessions: list[PlannedSession] = []
    for label in LABELS:
        count = size.attacks_per_label
        fast = round(count * FAST_SHARE) if label in PACED_LABELS else 0
        paces: list[Pace] = ["fast"] * fast + ["slow"] * (count - fast)
        rng.shuffle(paces)
        for index, pace in enumerate(paces):
            browse = rng.randint(*cfg.block.browse_seconds) if index % 2 else 0
            sessions.append(
                PlannedSession(
                    label=label,
                    pace=pace,
                    address=addresses.pop(),
                    browse_seconds=browse,
                    habits=draw_habits(rng, pages) if browse else None,
                )
            )
    users = range(size.normal_users)
    admins = set(rng.sample(users, round(len(users) * SSH_ADMIN_SHARE)))
    https = set(rng.sample(users, round(len(users) * TRIES_HTTPS_SHARE)))
    stayers = set(rng.sample(users, round(len(users) * STAYS_ALL_BLOCK_SHARE)))
    for user in users:
        habits = draw_habits(
            rng,
            pages,
            ssh_admin=user in admins,
            tries_https=user in https,
            stays_all_block=user in stayers,
        )
        sessions.append(
            PlannedSession(NORMAL_LABEL, "slow", addresses.pop(), 0, habits)
        )
    return sessions



def netns_names(address: str) -> tuple[str, str]:
    """(namespace, ipvlan link) for 192.168.56.N: ("cl-N", "clvN")."""
    octet = address.rsplit(".", 1)[1]
    return f"cl-{octet}", f"clv{octet}"


def check_netns_safety(
    netns: str,
    address: str,
    *,
    ip_runner: Callable[[Sequence[str]], str] = _run_ip,
) -> SafetyReport:
    """check_lab_route inside netns, plus no default route, the planned address,
    and a ping to the target.

    A ping, not a TCP connection like check_safety: sshd logs every connection
    to port 22, which put an SSH line from every session's address in the
    victim's logs, and the rules scored it as a second layer touched.
    """

    def run(argv: Sequence[str]) -> str:
        return ip_runner(["ip", "netns", "exec", netns, *argv])

    default_route = run(["ip", "-4", "route", "show", "default"]).strip()
    if default_route:
        raise SafetyError(
            f"namespace {netns} has a default route ({default_route!r}); "
            f"it must reach only {LAB_SUBNET}"
        )
    interface, attacker_ip, route_output = check_lab_route(run)
    if attacker_ip != address:
        raise SafetyError(
            f"namespace {netns} sends from {attacker_ip}, not its planned "
            f"address {address}"
        )
    try:
        run(["ping", "-c", "1", "-W", "3", TARGET_IP])
    except SafetyError as exc:
        raise SafetyError(
            f"target {TARGET_IP} did not answer a ping from {address}; "
            f"is the victim VM up? ({exc})"
        ) from exc
    return SafetyReport(
        interface=interface,
        attacker_ip=attacker_ip,
        route_output=route_output,
        reached_by="ping",
    )


def click_argv(url: str, *, max_time: int = 20) -> list[str]:
    return ["curl", "-s", "-o", "/dev/null", "--max-time", str(max_time), url]


def ssh_login_argv(user: str, password: str) -> list[str]:
    return [
        "sshpass",
        "-p",
        password,
        "ssh",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PreferredAuthentications=password",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "ConnectTimeout=20",
        f"{user}@{TARGET_IP}",
        "true",
    ]


class BlockRunner(LabRunner):
    """Runs a planned block. Every session gets its own namespace and address.

    Each attack session is a thread that opens its namespace at block start, browses
    if planned, and waits for a slot of its label, so at most LANE_WIDTHS of a label
    attack at once. Browsing holds no slot: an attacker keeps browsing until its slot
    frees, so its browsing lasts at least browse_seconds. Normal users are threads that run until the attacks are
    done plus block.tail_seconds. One lock serializes every write to notes.csv,
    sessions.jsonl and state.json.
    """

    def __init__(
        self,
        cfg: Config,
        state: dict[str, Any],
        rng: random.Random,
        *,
        ip_runner: Callable[[Sequence[str]], str] = _run_ip,
        **kwargs: Any,
    ):
        super().__init__(cfg, state, rng, **kwargs)
        self.ip_runner = ip_runner
        self._write_lock = threading.Lock()
        self._lanes = {
            label: threading.Semaphore(width) for label, width in LANE_WIDTHS.items()
        }
        self._lab_interface = ""
        self._problems = 0

    def run_block(self, sessions: Sequence[PlannedSession]) -> int:
        try:
            self._lab_interface = self.safety_checker().interface
            self._remove_leftover_namespaces()
        except SafetyError as exc:
            print(f"error: safety check failed: {exc}", file=sys.stderr)
            return 1
        users_stop = threading.Event()
        attacks = [
            self._thread(self._attack_session, session)
            for session in sessions
            if session.label != NORMAL_LABEL
        ]
        users = [
            self._thread(self._normal_user, session, users_stop)
            for session in sessions
            if session.label == NORMAL_LABEL
        ]
        for thread in attacks + users:
            thread.start()
        for thread in attacks:
            thread.join()
        self.stop_event.wait(self.cfg.block.tail_seconds)
        users_stop.set()
        for thread in users:
            thread.join()
        if self._problems:
            self.log(
                f"warning: {self._problems} of {len(sessions)} sessions did not "
                "finish; see the warnings above"
            )
        if self.stop_event.is_set():
            return 130
        return 1 if self._problems else 0

    def _thread(
        self, target: Callable[..., None], session: PlannedSession, *args: Any
    ) -> threading.Thread:
        def run() -> None:
            try:
                target(session, *args)
            except Exception as exc:
                self._problem(f"{session.label} from {session.address} failed: {exc}")

        return threading.Thread(target=run, daemon=True)

    def _problem(self, message: str) -> None:
        self.log(f"warning: {message}")
        with self._write_lock:
            self._problems += 1

    def _acquire(self, slot: threading.Semaphore) -> bool:
        while not self.stop_event.is_set():
            if slot.acquire(timeout=0.5):
                return True
        return False

    def _attack_session(self, session: PlannedSession) -> None:
        attack = self._lanes[session.label]
        holding_attack = False
        try:
            report = self._open_namespace(session)
            if report is None:
                return
            netns, _ = netns_names(session.address)
            browse_start = self.clock()
            finish_browsing = (
                self._start_browsing(netns, session.habits)
                if session.browse_seconds and session.habits
                else None
            )
            browsed = not self.stop_event.wait(session.browse_seconds)
            holding_attack = browsed and self._acquire(attack)
            attack_start = self.clock()
            if finish_browsing is not None:
                self._write_normal_row(
                    session,
                    browse_start,
                    attack_start,
                    f"browsing before {session.label}",
                    finish_browsing(),
                )
            if holding_attack:
                self._run_session(
                    session.label,
                    report,
                    session.pace,
                    netns=netns,
                    start=attack_start,
                )
        finally:
            try:
                self._close_namespace(session.address)
            finally:
                if holding_attack:
                    pause = self.cfg.block.port_scan_pause_seconds
                    # ufw's default log limit (10 lines, then 3 a minute) is shared
                    # by every address, so the next scan waits for it to refill.
                    # A victim with the README's per-address limit doesn't need this.
                    self.stop_event.wait(
                        self.rng.uniform(*self.cfg.block.gap_seconds)
                        + (pause if session.label == "port_scan" else 0)
                    )
                    attack.release()

    def _normal_user(
        self, session: PlannedSession, users_stop: threading.Event
    ) -> None:
        habits = session.habits
        assert habits is not None
        try:
            if self._open_namespace(session) is None:
                return
            netns, _ = netns_names(session.address)
            start = self.clock()
            tally: Counter[str] = Counter()
            while not users_stop.is_set():
                stretch_end = (
                    math.inf
                    if habits.stay_seconds is None
                    else self.monotonic() + habits.stay_seconds
                )
                while not users_stop.is_set() and self.monotonic() < stretch_end:
                    self._visit(netns, habits, users_stop, tally)
                    users_stop.wait(self.rng.uniform(*BREAK_SECONDS))
                users_stop.wait(self.rng.uniform(*AWAY_SECONDS))
            self._write_normal_row(session, start, self.clock(), "normal user", tally)
        finally:
            self._close_namespace(session.address)

    def _start_browsing(
        self, netns: str, habits: UserHabits
    ) -> Callable[[], Counter[str]]:
        stop = threading.Event()
        tally: Counter[str] = Counter()
        thread = threading.Thread(
            target=self._browse,
            args=(netns, habits, stop, tally, math.inf),
            daemon=True,
        )
        thread.start()

        def finish() -> Counter[str]:
            stop.set()
            thread.join()
            return tally

        return finish

    def _visit(
        self,
        netns: str,
        habits: UserHabits,
        stop: threading.Event,
        tally: Counter[str],
    ) -> None:
        if habits.tries_https and self.rng.random() < HTTPS_VISIT_SHARE:
            https = click_argv(f"https://{TARGET_IP}/", max_time=5)
            for _ in range(self.rng.randint(1, 2)):
                self._run_quietly(netns, https, stop)
                tally["https tries"] += 1
        if habits.ssh_admin and self.rng.random() < ADMIN_VISIT_SHARE:
            self._admin_login(netns, habits, stop, tally)
        visit_end = self.monotonic() + self.rng.uniform(*VISIT_SECONDS)
        self._browse(netns, habits, stop, tally, visit_end)

    def _browse(
        self,
        netns: str,
        habits: UserHabits,
        stop: threading.Event,
        tally: Counter[str],
        until: float,
    ) -> None:
        while not stop.is_set() and self.monotonic() < until:
            if self.rng.random() < habits.miss_rate:
                path = self.cfg.dvwa.base_path + self.rng.choice(OLD_LINKS)
            else:
                path = self.rng.choice(habits.page_pool)
            tally["requests"] += 1
            url = f"http://{TARGET_IP}{path}"
            if not self._run_quietly(netns, click_argv(url), stop):
                tally["failed requests"] += 1
            stop.wait(habits.think_seconds * self.rng.uniform(0.3, 2))

    def _admin_login(
        self,
        netns: str,
        habits: UserHabits,
        stop: threading.Event,
        tally: Counter[str],
    ) -> None:
        password = self.cfg.ssh.valid_password or ""
        if self.rng.random() < habits.typo_rate:
            for _ in range(self.rng.randint(1, 5)):
                if stop.is_set():
                    return
                user = self.rng.choice(WRONG_NAMES[: habits.wrong_names])
                wrong = password + str(self.rng.randint(0, 9))
                self._run_quietly(netns, ssh_login_argv(user, wrong), stop)
                tally["wrong passwords"] += 1
                stop.wait(self.rng.uniform(*WRONG_PASSWORD_GAP_SECONDS))
        if stop.is_set():
            return
        tally["ssh logins"] += 1
        if not self._run_quietly(netns, ssh_login_argv(LAB_USER, password), stop):
            tally["failed ssh logins"] += 1

    def _run_quietly(self, netns: str, argv: list[str], stop: threading.Event) -> bool:
        """Run argv inside netns without output; True if it exits 0."""
        try:
            proc = self.popen(
                ["ip", "netns", "exec", netns, *argv],
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            return False
        deadline = self.monotonic() + 60
        while True:
            try:
                return proc.wait(timeout=0.2) == 0
            except subprocess.TimeoutExpired:
                if stop.is_set() or self.monotonic() >= deadline:
                    terminate_process(proc)
                    return False

    def _write_normal_row(
        self,
        session: PlannedSession,
        start: datetime,
        end: datetime,
        what: str,
        tally: Counter[str],
    ) -> None:
        stopped = self.stop_event.is_set()
        notes = [what, *(f"{key} {count}" for key, count in sorted(tally.items()))]
        extra: dict[str, Any] = {"tally": dict(tally)}
        if session.habits:
            extra["habits"] = {
                **asdict(session.habits),
                "page_pool": len(session.habits.page_pool),
            }
        self._finalize(
            label=NORMAL_LABEL,
            start=start,
            end=end,
            argv=click_argv(f"{dvwa_base_url(self.cfg.dvwa)}/"),
            exit_code=None,
            status="stopped" if stopped else "completed",
            notes="; ".join(notes + (["stopped early"] if stopped else [])),
            log_path=None,
            extra=extra,
            from_ip=session.address,
        )

    def _finalize(self, **kwargs: Any) -> dict[str, Any]:
        with self._write_lock:
            return super()._finalize(**kwargs)

    def _mark_address(self, address: str) -> None:
        with self._write_lock:
            used = self.state.setdefault(ADDRESS_STATE_KEY, {})
            used[address] = round(self.clock().timestamp(), 3)
            save_state(self.cfg.output.state_file, self.state)

    def _open_namespace(self, session: PlannedSession) -> SafetyReport | None:
        """Create the session's namespace and check it; None if it is not safe."""
        netns, link = netns_names(session.address)
        self._mark_address(session.address)
        try:
            self._remove_namespace(session.address)
            for argv in (
                ["ip", "netns", "add", netns],
                [
                    "ip",
                    "link",
                    "add",
                    "link",
                    self._lab_interface,
                    "name",
                    link,
                    "type",
                    "ipvlan",
                    "mode",
                    "l2",
                ],
                ["ip", "link", "set", link, "netns", netns],
                [
                    "ip",
                    "-n",
                    netns,
                    "addr",
                    "add",
                    f"{session.address}/24",
                    "dev",
                    link,
                ],
                ["ip", "-n", netns, "link", "set", "lo", "up"],
                ["ip", "-n", netns, "link", "set", link, "up"],
            ):
                self.ip_runner(argv)
            return check_netns_safety(netns, session.address, ip_runner=self.ip_runner)
        except SafetyError as exc:
            self._problem(
                f"{session.label} from {session.address}: safety check failed, "
                f"nothing was run: {exc}"
            )
            return None

    def _close_namespace(self, address: str) -> None:
        try:
            self._remove_namespace(address)
        except SafetyError as exc:
            self.log(f"warning: could not delete the namespace of {address}: {exc}")
        self._mark_address(address)

    def _namespaces(self) -> set[str]:
        output = self.ip_runner(["ip", "netns", "list"])
        return {line.split()[0] for line in output.splitlines() if line.strip()}

    def _root_links(self) -> set[str]:
        output = self.ip_runner(["ip", "-o", "link", "show"])
        return set(re.findall(r"^\d+:\s+([^\s:@]+)", output, re.MULTILINE))

    def _remove_namespace(self, address: str) -> None:
        netns, link = netns_names(address)
        if netns in self._namespaces():
            self.ip_runner(["ip", "netns", "del", netns])
        if link in self._root_links():
            self.ip_runner(["ip", "link", "del", link])

    def _remove_leftover_namespaces(self) -> None:
        for netns in sorted(filter(NETNS_RE.fullmatch, self._namespaces())):
            self.ip_runner(["ip", "netns", "del", netns])
        for link in sorted(filter(LINK_RE.fullmatch, self._root_links())):
            self.ip_runner(["ip", "link", "del", link])


# ---------------------------------------------------------------------------
# dry run
# ---------------------------------------------------------------------------


def dry_run(
    cfg: Config,
    rng: random.Random,
    *,
    now: datetime | None = None,
    print_fn: Callable[[str], None] | None = None,
) -> int:
    printer = print_fn or print
    start_now = now or datetime.now()
    end = cfg.schedule.end_time
    if end is None:
        end = start_now + timedelta(days=3)
    if end <= start_now:
        printer("dry run: end_time is already in the past; nothing to schedule")
        return 0
    state = copy.deepcopy(load_state(cfg.output.state_file))
    scheduler = LabScheduler(cfg, state, rng)
    current = start_now
    count = 0
    printer(f"dry run against {TARGET_IP}; nothing will be executed")
    while count < 200 and current < end:
        nxt = scheduler.next_session(current)
        if nxt is None:
            next_midnight = datetime.combine(
                current.date() + timedelta(days=1), dt_time.min
            )
            current = min(next_midnight, end)
            continue
        if nxt.start_at >= end:
            break
        work_dir = Path("<run-dir>")
        plan = build_command_plan(
            nxt.label, cfg, rng, work_dir, dry_run=True, pace=nxt.pace
        )
        duration = timedelta(
            seconds=cfg.estimated_durations_seconds[nxt.label]
        )
        end_at = nxt.start_at + duration
        printer(
            f"{nxt.start_at:%Y-%m-%d %H:%M:%S}  {nxt.label:<17} "
            f"{plan.extra['pace']:<4}  {shlex.join(plan.argv)}"
        )
        record_session(state, nxt.label, nxt.start_at, end_at)
        current = end_at
        count += 1
    printer(f"dry run: {count} sessions planned, nothing executed")
    return 0


def describe_habits(habits: UserHabits) -> str:
    parts = [
        f"think {habits.think_seconds:.1f}s",
        f"{len(habits.page_pool)} pages",
        f"misses {habits.miss_rate:.0%}",
    ]
    if habits.ssh_admin:
        parts.append(
            f"ssh admin (typos {habits.typo_rate:.0%}, "
            f"{habits.wrong_names} wrong names)"
        )
    if habits.tries_https:
        parts.append("tries https")
    if habits.stay_seconds is None:
        parts.append("stays all block")
    else:
        parts.append(f"stays {habits.stay_seconds / 60:.0f} min at a time")
    return ", ".join(parts)


def print_block_plan(
    block: Block,
    cfg: Config,
    sessions: Sequence[PlannedSession],
    rng: random.Random,
    *,
    free_count: int,
    print_fn: Callable[[str], None] = print,
) -> None:
    print_fn(f"block {block} dry run against {TARGET_IP}; nothing will be executed")
    for session in sessions:
        if session.label == NORMAL_LABEL and session.habits:
            pace, detail = "", describe_habits(session.habits)
        else:
            plan = build_command_plan(
                session.label,
                cfg,
                rng,
                Path("<run-dir>"),
                dry_run=True,
                pace=session.pace,
            )
            browse = (
                f"browse {session.browse_seconds / 60:.0f} min"
                if session.browse_seconds
                else "no browse"
            )
            pace, detail = session.pace, f"{browse:<14}  {shlex.join(plan.argv)}"
        print_fn(f"{session.label:<17} {pace:<4}  {session.address:<15}  {detail}")
    counts = Counter(session.label for session in sessions)
    print_fn(
        "sessions: "
        + ", ".join(f"{label} {counts[label]}" for label in (*LABELS, NORMAL_LABEL))
    )
    print_fn(
        f"addresses: {len(sessions)} used, {free_count} free of "
        f"{len(cfg.block.address_pool)} in block.address_pool"
    )
    print_fn("dry run: nothing executed")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the CyberLedger lab attack schedule against the fixed "
            f"victim {TARGET_IP} on the host-only lab network."
        )
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help=f"path to the JSON config file (default: {DEFAULT_CONFIG_PATH})",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="print the planned schedule and commands without running anything",
    )
    mode.add_argument(
        "--once",
        choices=LABELS,
        metavar="LABEL",
        help=f"run one session of LABEL now ({', '.join(LABELS)})",
    )
    parser.add_argument(
        "--slow",
        action="store_true",
        help="with --once: run the slow version (about 5-12 minutes)",
    )
    parser.add_argument(
        "--block",
        choices=BLOCKS,
        help=(
            "run a train or test block: many sessions at once, each from its own "
            "lab address, plus normal users (needs root; add --dry-run to plan only)"
        ),
    )
    return parser


def _install_signal_handlers(
    stop_event: threading.Event,
) -> dict[int, Any]:
    previous: dict[int, Any] = {}

    def handler(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[sig] = signal.signal(sig, handler)
        except ValueError:
            # Not in the main thread (for example inside a test runner).
            pass
    return previous


def _restore_signal_handlers(previous: dict[int, Any]) -> None:
    for sig, old_handler in previous.items():
        try:
            signal.signal(sig, old_handler)
        except ValueError:
            pass


def _print_environment_problems(problems: list[str]) -> None:
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    print(
        "error: install the missing tools/wordlists or update the config "
        "before running (nothing was executed).",
        file=sys.stderr,
    )


def block_mode_config(cfg: Config) -> Config:
    """cfg with brute_force capped at BLOCK_BRUTE_FORCE_MAX_THREADS hydra threads."""
    threads = tuple(min(t, BLOCK_BRUTE_FORCE_MAX_THREADS) for t in cfg.ssh.threads)
    return replace(cfg, ssh=replace(cfg.ssh, threads=threads))


def run_block_mode(cfg: Config, block: Block, rng: random.Random, *, dry: bool) -> int:
    cfg = block_mode_config(cfg)
    if not dry:
        if not _running_as_root():
            print(
                "error: block mode needs root for network namespaces and nmap -sS; "
                "run it with sudo (nothing was executed)",
                file=sys.stderr,
            )
            return 1
        problems = validate_environment(cfg, block=True)
        if problems:
            _print_environment_problems(problems)
            return 1
        lock_path = cfg.output.state_file.with_name(cfg.output.state_file.name + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock = lock_path.open("w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(
                "error: another block is running with this state file; a second one "
                "would delete its namespaces (nothing was executed)",
                file=sys.stderr,
            )
            return 1
    try:
        state = load_state(cfg.output.state_file)
        free = available_addresses(
            cfg.block.address_pool, state.get(ADDRESS_STATE_KEY, {}), time.time()
        )
        sessions = plan_block(block, cfg, rng, free)
    except (StateError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if dry:
        print_block_plan(block, cfg, sessions, rng, free_count=len(free))
        return 0
    stop_event = threading.Event()
    previous_handlers = _install_signal_handlers(stop_event)
    try:
        return BlockRunner(cfg, state, rng, stop_event=stop_event).run_block(sessions)
    except (StateError, OSError) as exc:
        print(f"error: could not record the session: {exc}", file=sys.stderr)
        return 1
    finally:
        _restore_signal_handlers(previous_handlers)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.slow and not args.once:
        parser.error("--slow only works with --once")
    if args.block and args.once:
        parser.error("--block does not work with --once")
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rng = random.Random()

    if args.block:
        return run_block_mode(cfg, args.block, rng, dry=args.dry_run)

    if args.dry_run:
        try:
            return dry_run(cfg, rng)
        except (ConfigError, StateError, CommandError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    problems = validate_environment(cfg)
    if problems:
        _print_environment_problems(problems)
        return 1

    try:
        state = load_state(cfg.output.state_file)
    except StateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    stop_event = threading.Event()
    previous_handlers = _install_signal_handlers(stop_event)
    try:
        runner = LabRunner(cfg, state, rng, stop_event=stop_event)
        if args.once:
            try:
                record = runner.run_once(
                    args.once, "slow" if args.slow else "fast"
                )
            except SafetyError as exc:
                print(f"error: safety check failed: {exc}", file=sys.stderr)
                return 1
            except (StateError, OSError) as exc:
                print(f"error: could not record the session: {exc}", file=sys.stderr)
                return 1
            print(
                f"{record['status']} {args.once}: "
                f"{format_csv_time(datetime.fromtimestamp(record['start_epoch']))} "
                f"to {format_csv_time(datetime.fromtimestamp(record['end_epoch']))} "
                f"({record['notes']})"
            )
            return 0 if record["status"] == "completed" else 1
        try:
            return runner.run(cfg.schedule.end_time)
        except (StateError, OSError) as exc:
            print(f"error: could not record the session: {exc}", file=sys.stderr)
            return 1
    finally:
        _restore_signal_handlers(previous_handlers)


if __name__ == "__main__":
    sys.exit(main())
