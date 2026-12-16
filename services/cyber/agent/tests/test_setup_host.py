from __future__ import annotations

import subprocess
from pathlib import Path

from cyberledger_agent.setup_host import (
    SetupPaths,
    read_bundled_asset,
    setup_linux_host,
    uninstall_linux_host,
)


def test_bundled_assets_exist() -> None:
    for name in (
        "allowlist.txt.example",
        "cyberledger-agent.service",
        "cyberledger-ufw.sudoers",
        "fluent-bit.conf",
        "fluent-bit-windows.conf",
        "parsers.conf",
    ):
        assert len(read_bundled_asset(name)) > 0


def test_setup_linux_host_writes_configs_and_runs_commands(tmp_path: Path) -> None:
    commands: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    paths = SetupPaths(
        install_dir=tmp_path / "opt",
        config_dir=tmp_path / "etc" / "cyberledger",
        state_dir=tmp_path / "var" / "lib" / "cyberledger",
        sudoers_path=tmp_path / "etc" / "sudoers.d" / "cyberledger-ufw",
        systemd_unit_path=tmp_path / "etc" / "systemd" / "system" / "cyberledger-agent.service",
        fluent_bit_dir=tmp_path / "etc" / "fluent-bit" / "cyberledger",
        fluent_bit_unit_path=tmp_path / "etc" / "systemd" / "system" / "fluent-bit.service",
        fluent_bit_dropin_dir=tmp_path / "etc" / "systemd" / "system" / "fluent-bit.service.d",
        app_log_dir=tmp_path / "var" / "log" / "cyberledger-app",
    )
    legacy_dropin = paths.fluent_bit_dropin_dir / "cyberledger.conf"
    legacy_dropin.parent.mkdir(parents=True, exist_ok=True)
    legacy_dropin.write_text("[Service]\nExecStart=/old/path\n", encoding="utf-8")

    setup_linux_host(
        skip_fluent_bit=False,
        paths=paths,
        run_fn=fake_run,
        find_fluent_bit_fn=lambda: "/opt/fluent-bit/bin/fluent-bit",
        user_exists_fn=lambda _name: False,
        chown_state_dir=False,
    )

    assert (paths.config_dir / "allowlist.txt").is_file()
    assert paths.sudoers_path.is_file()
    assert paths.systemd_unit_path.is_file()
    assert (paths.fluent_bit_dir / "fluent-bit.conf").is_file()
    assert (paths.fluent_bit_dir / "parsers.conf").is_file()

    unit = paths.fluent_bit_unit_path.read_text(encoding="utf-8")
    assert "ExecStart=/opt/fluent-bit/bin/fluent-bit -c " in unit
    assert "WantedBy=multi-user.target" in unit
    assert not legacy_dropin.exists()

    assert ["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "cyberledger"] in commands
    assert ["visudo", "-cf", str(paths.sudoers_path)] in commands
    assert ["systemctl", "enable", "--now", "fluent-bit.service"] in commands
    assert ["systemctl", "restart", "fluent-bit.service"] in commands


def test_setup_linux_host_preserves_existing_allowlist_and_skips_fluent_bit(tmp_path: Path) -> None:
    commands: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    paths = SetupPaths(
        install_dir=tmp_path / "opt",
        config_dir=tmp_path / "etc" / "cyberledger",
        state_dir=tmp_path / "var" / "lib" / "cyberledger",
        sudoers_path=tmp_path / "etc" / "sudoers.d" / "cyberledger-ufw",
        systemd_unit_path=tmp_path / "etc" / "systemd" / "system" / "cyberledger-agent.service",
        fluent_bit_dir=tmp_path / "etc" / "fluent-bit" / "cyberledger",
        fluent_bit_unit_path=tmp_path / "etc" / "systemd" / "system" / "fluent-bit.service",
        fluent_bit_dropin_dir=tmp_path / "etc" / "systemd" / "system" / "fluent-bit.service.d",
        app_log_dir=tmp_path / "var" / "log" / "cyberledger-app",
    )
    paths.config_dir.mkdir(parents=True, exist_ok=True)
    (paths.config_dir / "allowlist.txt").write_text("10.0.0.1/32\n", encoding="utf-8")

    setup_linux_host(
        skip_fluent_bit=True,
        paths=paths,
        run_fn=fake_run,
        user_exists_fn=lambda _name: True,
        chown_state_dir=False,
    )

    assert (paths.config_dir / "allowlist.txt").read_text(encoding="utf-8") == "10.0.0.1/32\n"
    assert not (paths.fluent_bit_dir / "fluent-bit.conf").exists()
    assert not any("fluent-bit.service" in cmd for cmd in commands)


def test_uninstall_linux_host_removes_files_and_respects_keep_config(tmp_path: Path) -> None:
    commands: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    paths = SetupPaths(
        install_dir=tmp_path / "opt",
        config_dir=tmp_path / "etc" / "cyberledger",
        state_dir=tmp_path / "var" / "lib" / "cyberledger",
        sudoers_path=tmp_path / "etc" / "sudoers.d" / "cyberledger-ufw",
        systemd_unit_path=tmp_path / "etc" / "systemd" / "system" / "cyberledger-agent.service",
        fluent_bit_dir=tmp_path / "etc" / "fluent-bit" / "cyberledger",
        fluent_bit_unit_path=tmp_path / "etc" / "systemd" / "system" / "fluent-bit.service",
        fluent_bit_dropin_dir=tmp_path / "etc" / "systemd" / "system" / "fluent-bit.service.d",
        app_log_dir=tmp_path / "var" / "log" / "cyberledger-app",
    )
    bin_dir = tmp_path / "usr" / "local" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "cyberledger").write_text("shim", encoding="utf-8")
    (bin_dir / "cyberledger-agent").write_text("shim", encoding="utf-8")

    setup_linux_host(
        skip_fluent_bit=False,
        paths=paths,
        run_fn=fake_run,
        find_fluent_bit_fn=lambda: "/opt/fluent-bit/bin/fluent-bit",
        user_exists_fn=lambda _name: True,
        chown_state_dir=False,
    )
    (paths.config_dir / "agent.env").write_text("CYBERLEDGER_API_KEY=cl_live_x\n", encoding="utf-8")

    uninstall_linux_host(keep_config=True, paths=paths, bin_dir=bin_dir, run_fn=fake_run)
    assert not paths.install_dir.exists()
    assert not paths.systemd_unit_path.exists()
    assert not paths.fluent_bit_unit_path.exists()
    assert not paths.sudoers_path.exists()
    assert not (bin_dir / "cyberledger").exists()
    assert (paths.config_dir / "agent.env").is_file()
    assert ["systemctl", "disable", "--now", "fluent-bit.service"] in commands

    uninstall_linux_host(keep_config=False, paths=paths, bin_dir=bin_dir, run_fn=fake_run)
    assert not paths.config_dir.exists()
