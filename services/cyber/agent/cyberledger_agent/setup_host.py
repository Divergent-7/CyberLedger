from __future__ import annotations

import importlib.resources
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

try:
    import pwd
except ImportError:  # pragma: no cover - Windows
    pwd = None  # type: ignore[assignment]

RunFn = Callable[..., subprocess.CompletedProcess[str]]

DEFAULT_INSTALL_DIR = Path("/opt/cyberledger-agent")
DEFAULT_CONFIG_DIR = Path("/etc/cyberledger")
DEFAULT_STATE_DIR = Path("/var/lib/cyberledger")
DEFAULT_SUDOERS_PATH = Path("/etc/sudoers.d/cyberledger-ufw")
DEFAULT_SYSTEMD_UNIT_PATH = Path("/etc/systemd/system/cyberledger-agent.service")
DEFAULT_FLUENT_BIT_DIR = Path("/etc/fluent-bit/cyberledger")
DEFAULT_FLUENT_BIT_UNIT_PATH = Path("/etc/systemd/system/fluent-bit.service")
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
    fluent_bit_unit_path: Path = DEFAULT_FLUENT_BIT_UNIT_PATH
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
            if pwd is None:
                return False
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

    if chown_state_dir and pwd is not None:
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

    # The upstream package does not reliably ship a systemd unit, so install a complete
    # CyberLedger-owned unit instead of relying on a drop-in for a unit that may not exist.
    unit_content = (
        "[Unit]\n"
        "Description=CyberLedger Fluent Bit log collector\n"
        "Documentation=https://docs.fluentbit.io/manual\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={flb_bin} -c {paths.fluent_bit_dir / 'fluent-bit.conf'}\n"
        "Restart=always\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ).encode("utf-8")
    _write_file(paths.fluent_bit_unit_path, unit_content, 0o644)
    # Remove the legacy drop-in written by older agent versions.
    _remove_path(paths.fluent_bit_dropin_dir / "cyberledger.conf")
    if paths.fluent_bit_dropin_dir.is_dir():
        try:
            paths.fluent_bit_dropin_dir.rmdir()
        except OSError:
            pass

    run_fn(["systemctl", "daemon-reload"])
    run_fn(["systemctl", "enable", "--now", "fluent-bit.service"])
    run_fn(["systemctl", "restart", "fluent-bit.service"])


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def uninstall_linux_host(
    *,
    keep_config: bool = False,
    paths: SetupPaths = SetupPaths(),
    bin_dir: Path = Path("/usr/local/bin"),
    run_fn: RunFn = _default_run,
) -> None:
    """Stop services and remove CyberLedger host files on Linux."""
    if shutil.which("systemctl"):
        run_fn(["systemctl", "disable", "--now", "cyberledger-agent.service"], check=False)
        run_fn(["systemctl", "disable", "--now", "fluent-bit.service"], check=False)

    _remove_path(paths.systemd_unit_path)
    _remove_path(paths.fluent_bit_unit_path)
    _remove_path(paths.fluent_bit_dropin_dir / "cyberledger.conf")
    if paths.fluent_bit_dropin_dir.is_dir():
        try:
            paths.fluent_bit_dropin_dir.rmdir()
        except OSError:
            pass

    if shutil.which("systemctl"):
        run_fn(["systemctl", "daemon-reload"], check=False)

    _remove_path(paths.sudoers_path)
    _remove_path(paths.fluent_bit_dir)
    _remove_path(paths.state_dir)
    _remove_path(bin_dir / "cyberledger")
    _remove_path(bin_dir / "cyberledger-agent")
    _remove_path(paths.install_dir)
    if not keep_config:
        _remove_path(paths.config_dir)


def uninstall_windows_host(
    *,
    keep_config: bool = False,
    base_dir: Path | None = None,
    task_name: str = "CyberLedgerAgent",
    fluent_service_name: str = "CyberLedgerFluentBit",
    run_fn: RunFn = _default_run,
) -> None:
    """Stop and remove CyberLedger Windows task, Fluent Bit service, PATH entry, and install directory."""
    resolved_base = base_dir or (Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "CyberLedger")
    bin_dir = resolved_base / "bin"

    schtasks = shutil.which("schtasks") or "schtasks"
    run_fn([schtasks, "/End", "/TN", task_name], check=False)
    run_fn([schtasks, "/Delete", "/TN", task_name, "/F"], check=False)

    sc_bin = shutil.which("sc") or shutil.which("sc.exe") or "sc.exe"
    run_fn([sc_bin, "stop", fluent_service_name], check=False)
    run_fn([sc_bin, "delete", fluent_service_name], check=False)

    ps_bin = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
    clean_path_cmd = (
        '$target = "' + str(bin_dir).replace('"', '`"') + '".TrimEnd("\\"); '
        '$mp = [Environment]::GetEnvironmentVariable("Path", "Machine"); '
        'if ($mp) { '
        '$kept = $mp.Split(";") | Where-Object { $_ -and $_.TrimEnd("\\") -ine $target }; '
        '[Environment]::SetEnvironmentVariable("Path", ($kept -join ";"), "Machine") '
        '}'
    )
    run_fn([ps_bin, "-NoProfile", "-NonInteractive", "-Command", clean_path_cmd], check=False)

    if keep_config:
        for sub in ("bin", "venv", "fluent-bit", "flb-storage", "logs"):
            _remove_path(resolved_base / sub)
    else:
        _remove_path(resolved_base)
        # If invoked from inside C:\ProgramData\CyberLedger\venv, schedule a delayed cleanup after exit.
        if resolved_base.exists():
            cmd_exe = shutil.which("cmd") or "cmd.exe"
            subprocess.Popen(
                [cmd_exe, "/c", f'timeout /t 2 /nobreak >nul & rmdir /s /q "{resolved_base}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
