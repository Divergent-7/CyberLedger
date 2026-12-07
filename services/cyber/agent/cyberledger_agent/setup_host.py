from __future__ import annotations

import importlib.resources
import os
import pwd
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

RunFn = Callable[..., subprocess.CompletedProcess[str]]

DEFAULT_INSTALL_DIR = Path("/opt/cyberledger-agent")
DEFAULT_CONFIG_DIR = Path("/etc/cyberledger")
DEFAULT_STATE_DIR = Path("/var/lib/cyberledger")
DEFAULT_SUDOERS_PATH = Path("/etc/sudoers.d/cyberledger-ufw")
DEFAULT_SYSTEMD_UNIT_PATH = Path("/etc/systemd/system/cyberledger-agent.service")
DEFAULT_FLUENT_BIT_DIR = Path("/etc/fluent-bit/cyberledger")
DEFAULT_FLUENT_BIT_DROPIN_DIR = Path("/etc/systemd/system/fluent-bit.service.d")
DEFAULT_APP_LOG_DIR = Path("/var/log/cyberledger-app")


@dataclass(frozen=True)
class SetupPaths:
    install_dir: Path = DEFAULT_INSTALL_DIR
    config_dir: Path = DEFAULT_CONFIG_DIR
    state_dir: Path = DEFAULT_STATE_DIR
    sudoers_path: Path = DEFAULT_SUDOERS_PATH
    systemd_unit_path: Path = DEFAULT_SYSTEMD_UNIT_PATH
    fluent_bit_dir: Path = DEFAULT_FLUENT_BIT_DIR
    fluent_bit_dropin_dir: Path = DEFAULT_FLUENT_BIT_DROPIN_DIR
    app_log_dir: Path = DEFAULT_APP_LOG_DIR


def read_bundled_asset(name: str) -> bytes:
    asset = importlib.resources.files("cyberledger_agent").joinpath("assets", name)
    return asset.read_bytes()


def _write_file(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)


def _find_fluent_bit_bin() -> str | None:
    found = shutil.which("fluent-bit")
    if found:
        return found
    opt_bin = Path("/opt/fluent-bit/bin/fluent-bit")
    if opt_bin.is_file() and os.access(opt_bin, os.X_OK):
        return str(opt_bin)
    return None


def _default_run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, check=check, text=True)


def setup_linux_host(
    *,
    skip_fluent_bit: bool = False,
    paths: SetupPaths = SetupPaths(),
    run_fn: RunFn = _default_run,
    find_fluent_bit_fn: Callable[[], str | None] = _find_fluent_bit_bin,
    user_exists_fn: Callable[[str], bool] | None = None,
    chown_state_dir: bool = True,
) -> None:
    """Configure the Linux host user, directories, sudoers, systemd unit, and Fluent Bit."""
    if user_exists_fn is None:
        def _pwd_exists(name: str) -> bool:
            try:
                pwd.getpwnam(name)
                return True
            except KeyError:
                return False

        user_exists_fn = _pwd_exists

    if not user_exists_fn("cyberledger"):
        run_fn(
            [
                "useradd",
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "cyberledger",
            ]
        )

    for directory in (paths.install_dir, paths.config_dir, paths.state_dir):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o755)

    if chown_state_dir:
        pw = pwd.getpwnam("cyberledger")
        os.chown(paths.state_dir, pw.pw_uid, pw.pw_gid)

    allowlist_path = paths.config_dir / "allowlist.txt"
    if not allowlist_path.exists():
        _write_file(allowlist_path, read_bundled_asset("allowlist.txt.example"), 0o644)

    _write_file(paths.sudoers_path, read_bundled_asset("cyberledger-ufw.sudoers"), 0o440)
    run_fn(["visudo", "-cf", str(paths.sudoers_path)])

    _write_file(
        paths.systemd_unit_path,
        read_bundled_asset("cyberledger-agent.service"),
        0o644,
    )
    run_fn(["systemctl", "daemon-reload"])

    if skip_fluent_bit:
        return

    flb_bin = find_fluent_bit_fn()
    if not flb_bin:
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        run_fn(
            [
                "sh",
                "-c",
                "curl -fsSL https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh",
            ],
            env=env,
        )
        flb_bin = find_fluent_bit_fn()

    if not flb_bin:
        raise RuntimeError("Fluent Bit binary not found after install")

    flb_storage_dir = paths.state_dir / "flb-storage"
    for directory in (paths.fluent_bit_dir, flb_storage_dir, paths.app_log_dir):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o755)

    _write_file(
        paths.fluent_bit_dir / "fluent-bit.conf",
        read_bundled_asset("fluent-bit.conf"),
        0o644,
    )
    _write_file(
        paths.fluent_bit_dir / "parsers.conf",
        read_bundled_asset("parsers.conf"),
        0o644,
    )

    dropin_path = paths.fluent_bit_dropin_dir / "cyberledger.conf"
    dropin_content = (
        "[Service]\n"
        "ExecStart=\n"
        f"ExecStart={flb_bin} -c {paths.fluent_bit_dir / 'fluent-bit.conf'}\n"
    ).encode("utf-8")
    _write_file(dropin_path, dropin_content, 0o644)

    run_fn(["systemctl", "daemon-reload"])
    run_fn(["systemctl", "enable", "--now", "fluent-bit.service"])
    run_fn(["systemctl", "restart", "fluent-bit.service"])
