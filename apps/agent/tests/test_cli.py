from __future__ import annotations

import io
import json
from pathlib import Path
import stat
from unittest.mock import patch

import httpx

from cyberledger_agent.cli import load_env_file, main_cli, write_agent_env_atomic


def _json_response(status: int, body: dict[str, object], url: str = "https://api.cyberledger.dev") -> httpx.Response:
    return httpx.Response(
        status_code=status,
        json=body,
        request=httpx.Request("POST", url),
    )


def test_load_env_file_parses_key_values(tmp_path: Path) -> None:
    env_file = tmp_path / "agent.env"
    env_file.write_text(
        '# comment\nCYBERLEDGER_API_URL=https://api.cyberledger.dev\nCYBERLEDGER_API_KEY="cl_live_abc"\n',
        encoding="utf-8",
    )
    parsed = load_env_file(env_file)
    assert parsed["CYBERLEDGER_API_URL"] == "https://api.cyberledger.dev"
    assert parsed["CYBERLEDGER_API_KEY"] == "cl_live_abc"


def test_allowlist_add_and_list(tmp_path: Path, capsys) -> None:
    allow_file = tmp_path / "allowlist.txt"
    assert main_cli(["allowlist", "add", "198.51.100.10", "--file", str(allow_file)]) == 0
    assert "Added 198.51.100.10/32" in capsys.readouterr().out

    # Duplicate is a no-op
    assert main_cli(["allowlist", "add", "198.51.100.10/32", "--file", str(allow_file)]) == 0
    assert "already in" in capsys.readouterr().out

    assert main_cli(["allowlist", "list", "--file", str(allow_file)]) == 0
    assert capsys.readouterr().out.strip() == "198.51.100.10/32"

    # Invalid CIDR returns exit code 2
    assert main_cli(["allowlist", "add", "not-an-ip", "--file", str(allow_file)]) == 2


def test_status_reports_healthy_api(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    env_file.write_text("CYBERLEDGER_API_URL=https://api.cyberledger.dev\n", encoding="utf-8")

    with patch(
        "cyberledger_agent.cli.httpx.get",
        return_value=_json_response(
            200,
            {"status": "ok", "database": "neondb", "redis": "ok"},
            "https://api.cyberledger.dev/health",
        ),
    ):
        rc = main_cli(["status", "--env-file", str(env_file)])

    assert rc == 0
    out = capsys.readouterr().out
    assert "https://api.cyberledger.dev" in out
    assert "ok (db=neondb, redis=ok)" in out


def test_test_command_sends_ingest_event(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    env_file.write_text(
        "CYBERLEDGER_API_URL=https://api.cyberledger.dev\nCYBERLEDGER_API_KEY=cl_live_testkey\n",
        encoding="utf-8",
    )

    with patch(
        "cyberledger_agent.cli.httpx.post",
        return_value=_json_response(
            202,
            {"status": "accepted", "job_id": "42", "accepted": 1},
            "https://api.cyberledger.dev/api/v1/ingest",
        ),
    ) as mocked:
        rc = main_cli(["test", "--env-file", str(env_file), "--hostname", "web-01"])

    assert rc == 0
    out = capsys.readouterr().out
    assert "HTTP 202" in out
    assert "job_id=42" in out
    assert mocked.call_args.args[0] == "https://api.cyberledger.dev/api/v1/ingest"
    assert mocked.call_args.kwargs["headers"]["x-api-key"] == "cl_live_testkey"


def test_test_command_requires_api_key(tmp_path: Path, capsys) -> None:
    rc = main_cli(["test", "--env-file", str(tmp_path / "missing.env")])
    assert rc == 2
    assert "missing API key" in capsys.readouterr().err


def test_test_command_handles_permission_denied_cleanly(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    env_file.write_text("CYBERLEDGER_API_KEY=cl_live_secret\n", encoding="utf-8")
    with patch("cyberledger_agent.cli.load_env_file", side_effect=PermissionError("denied")):
        rc = main_cli(["test", "--env-file", str(env_file)])
    assert rc == 1
    err = capsys.readouterr().err
    assert "sudo cyberledger test" in err
    assert "Traceback" not in err


def test_status_handles_permission_denied_gracefully(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    with (
        patch("cyberledger_agent.cli.load_env_file", side_effect=PermissionError("denied")),
        patch(
            "cyberledger_agent.cli.httpx.get",
            return_value=_json_response(
                200,
                {"status": "ok", "database": "neondb", "redis": "ok"},
                "https://api.cyberledger.dev/health",
            ),
        ),
    ):
        rc = main_cli(["status", "--env-file", str(env_file)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "re-run with sudo" in out


def test_update_requires_root(capsys) -> None:
    with patch("cyberledger_agent.cli.os.geteuid", return_value=1000):
        rc = main_cli(["update"])
    assert rc == 1
    assert "sudo cyberledger update" in capsys.readouterr().err


def test_update_downloads_runs_installer_and_restarts_service(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    env_file.write_text("CYBERLEDGER_API_KEY=cl_live_existing\n", encoding="utf-8")

    fake_script_resp = httpx.Response(
        status_code=200,
        content=b"#!/usr/bin/env bash\nexit 0\n",
        request=httpx.Request("GET", "https://www.cyberledger.dev/install.sh"),
    )

    class _FakeProc:
        returncode = 0

    with (
        patch("cyberledger_agent.cli.os.geteuid", return_value=0),
        patch("cyberledger_agent.cli.httpx.get", return_value=fake_script_resp),
        patch("subprocess.run", return_value=_FakeProc()) as mocked_run,
        patch("shutil.which", return_value="/usr/bin/systemctl"),
    ):
        rc = main_cli(
            [
                "update",
                "--package-spec",
                "cyberledger-agent==0.1.0",
                "--skip-fluent-bit",
                "--env-file",
                str(env_file),
            ]
        )

    assert rc == 0
    assert "CyberLedger updated successfully." in capsys.readouterr().out
    first_call = mocked_run.call_args_list[0]
    first_cmd = first_call.args[0]
    first_env = first_call.kwargs["env"]
    assert first_cmd[0] == "bash"
    assert first_env["CYBERLEDGER_PACKAGE_SPEC"] == "cyberledger-agent==0.1.0"
    assert first_env["CYBERLEDGER_SKIP_FLUENT_BIT"] == "true"
    # Preserves existing agent.env untouched
    assert "cl_live_existing" in env_file.read_text(encoding="utf-8")


def test_write_agent_env_atomic_sets_mode_and_is_idempotent(tmp_path: Path) -> None:
    env_file = tmp_path / "nested" / "agent.env"
    write_agent_env_atomic(env_file, {"CYBERLEDGER_API_KEY": "cl_live_first"})
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o640
    assert load_env_file(env_file) == {"CYBERLEDGER_API_KEY": "cl_live_first"}

    # Re-writing overwrites atomically and leaves no leftover temp files
    write_agent_env_atomic(
        env_file,
        {
            "CYBERLEDGER_API_URL": "https://api.cyberledger.dev",
            "CYBERLEDGER_API_KEY": "cl_live_second",
        },
    )
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o640
    assert load_env_file(env_file) == {
        "CYBERLEDGER_API_URL": "https://api.cyberledger.dev",
        "CYBERLEDGER_API_KEY": "cl_live_second",
    }
    assert list(env_file.parent.iterdir()) == [env_file]


def test_auth_device_code_flow_pending_then_approved(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    sleeps: list[float] = []
    responses = iter(
        [
            _json_response(
                200,
                {
                    "device_code": "dev_123",
                    "user_code": "ABCD-1234",
                    "verification_uri_complete": "https://console.cyberledger.dev/pair?code=ABCD-1234",
                    "interval": 2,
                },
            ),
            _json_response(200, {"status": "pending"}),
            _json_response(200, {"status": "approved", "api_key": "cl_live_paired_999"}),
        ]
    )

    with (
        patch("cyberledger_agent.cli.httpx.post", side_effect=lambda *_a, **_kw: next(responses)) as mocked_http,
        patch("cyberledger_agent.cli.platform.platform", return_value="Linux-6.1-x86_64"),
        patch("shutil.which", return_value="/usr/bin/systemctl"),
        patch("subprocess.run") as mocked_subproc,
    ):
        rc = main_cli(
            [
                "auth",
                "--api-url",
                "https://api.cyberledger.dev",
                "--hostname",
                "prod-web-01",
                "--allowlist",
                "10.0.0.0/8,192.168.1.10/32",
                "--dry-run",
                "--env-file",
                str(env_file),
            ],
            sleep_fn=sleeps.append,
        )

    assert rc == 0
    assert sleeps == [2.0]
    out = capsys.readouterr().out
    assert "Open this URL in your browser to pair this host:" in out
    assert "https://console.cyberledger.dev/pair?code=ABCD-1234" in out
    assert "Pairing code: ABCD-1234" in out
    assert "Waiting for approval..." in out
    assert "Host paired! Run 'cyberledger status' or 'sudo cyberledger test' to verify." in out

    # Verify HTTP requests
    assert mocked_http.call_count == 3
    assert mocked_http.call_args_list[0].args[0] == "https://api.cyberledger.dev/api/v1/device-auth/start"
    start_body = mocked_http.call_args_list[0].kwargs["json"]
    assert start_body["hostname"] == "prod-web-01"
    assert start_body["os_info"]

    assert mocked_http.call_args_list[1].args[0] == "https://api.cyberledger.dev/api/v1/device-auth/poll"
    assert mocked_http.call_args_list[1].kwargs["json"] == {"device_code": "dev_123"}

    # Verify written config and permissions
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o640
    written = load_env_file(env_file)
    assert written["CYBERLEDGER_API_KEY"] == "cl_live_paired_999"
    assert written["CYBERLEDGER_HOSTNAME"] == "prod-web-01"
    assert written["CYBERLEDGER_LOCAL_ALLOWLIST"] == "10.0.0.0/8,192.168.1.10/32"
    assert written["CYBERLEDGER_DRY_RUN"] == "true"

    # Verify systemd service was enabled/restarted
    assert mocked_subproc.call_count == 2
    assert mocked_subproc.call_args_list[0].args[0] == [
        "systemctl",
        "enable",
        "--now",
        "cyberledger-agent.service",
    ]
    assert mocked_subproc.call_args_list[1].args[0] == [
        "systemctl",
        "restart",
        "cyberledger-agent.service",
    ]


def test_auth_device_code_flow_denied(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    responses = iter(
        [
            _json_response(
                200,
                {
                    "device_code": "dev_denied",
                    "user_code": "DENY-0001",
                    "verification_uri_complete": "https://console.cyberledger.dev/pair?code=DENY-0001",
                    "interval": 1,
                },
            ),
            _json_response(200, {"status": "denied"}),
        ]
    )

    with patch("cyberledger_agent.cli.httpx.post", side_effect=lambda *_a, **_kw: next(responses)):
        rc = main_cli(
            ["auth", "--env-file", str(env_file), "--no-restart"],
            sleep_fn=lambda _s: None,
        )

    assert rc == 1
    assert "Pairing request was denied." in capsys.readouterr().err
    assert not env_file.exists()


def test_auth_device_code_flow_expired(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    responses = iter(
        [
            _json_response(
                200,
                {
                    "device_code": "dev_expired",
                    "user_code": "EXPD-0001",
                    "verification_uri_complete": "https://console.cyberledger.dev/pair?code=EXPD-0001",
                    "interval": 1,
                },
            ),
            _json_response(200, {"status": "expired"}),
        ]
    )

    with patch("cyberledger_agent.cli.httpx.post", side_effect=lambda *_a, **_kw: next(responses)):
        rc = main_cli(
            ["auth", "--env-file", str(env_file), "--no-restart"],
            sleep_fn=lambda _s: None,
        )

    assert rc == 1
    assert "Pairing code expired. Run 'cyberledger auth' to try again." in capsys.readouterr().err
    assert not env_file.exists()


def test_auth_key_stdin_writes_env_and_skips_restart(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    with (
        patch("sys.stdin", io.StringIO("cl_live_stdin_secret\n")),
        patch("subprocess.run") as mocked_subproc,
    ):
        rc = main_cli(
            [
                "auth",
                "--key-stdin",
                "--env-file",
                str(env_file),
                "--hostname",
                "edge-02",
                "--no-restart",
            ]
        )

    assert rc == 0
    assert mocked_subproc.call_count == 0
    assert "Host paired!" in capsys.readouterr().out
    written = load_env_file(env_file)
    assert written["CYBERLEDGER_API_KEY"] == "cl_live_stdin_secret"
    assert written["CYBERLEDGER_HOSTNAME"] == "edge-02"
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o640


def test_auth_key_stdin_rejects_invalid_prefix(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    with patch("sys.stdin", io.StringIO("not_a_valid_key\n")):
        rc = main_cli(["auth", "--key-stdin", "--env-file", str(env_file), "--no-restart"])

    assert rc == 2
    assert "cl_live_" in capsys.readouterr().err
    assert not env_file.exists()


def test_windows_mode_auth_status_and_test_payload(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    with (
        patch("cyberledger_agent.cli.is_windows", return_value=True),
        patch("cyberledger_agent.config.is_windows", return_value=True),
        patch("sys.stdin", io.StringIO("cl_live_win_secret\n")),
    ):
        rc = main_cli(
            [
                "auth",
                "--key-stdin",
                "--env-file",
                str(env_file),
                "--hostname",
                "WIN-EDGE-01",
                "--no-restart",
            ]
        )

    assert rc == 0
    written = load_env_file(env_file)
    assert written["CYBERLEDGER_FIREWALL_BACKEND"] == "windows_firewall"
    assert written["CYBERLEDGER_USE_SUDO"] == "false"

    with (
        patch("cyberledger_agent.cli.is_windows", return_value=True),
        patch("cyberledger_agent.config.is_windows", return_value=True),
        patch(
            "cyberledger_agent.cli.httpx.post",
            return_value=_json_response(
                202,
                {"status": "accepted", "job_id": "99", "accepted": 1},
                "https://api.cyberledger.dev/api/v1/ingest",
            ),
        ) as mocked,
    ):
        rc = main_cli(["test", "--env-file", str(env_file)])

    assert rc == 0
    body = mocked.call_args.kwargs["json"]
    assert body["service_name"] == "windows_security"
    assert body["events"][0]["EventID"] == 4625
    assert body["events"][0]["IpAddress"] == "203.0.113.45"
    assert "HTTP 202" in capsys.readouterr().out


def test_windows_write_agent_env_tightens_acls_with_icacls(tmp_path: Path) -> None:
    env_file = tmp_path / "agent.env"

    class _FakeProc:
        returncode = 0
        stdout = ""
        stderr = ""

    with (
        patch("cyberledger_agent.cli.is_windows", return_value=True),
        patch("cyberledger_agent.cli.shutil.which", return_value=r"C:\Windows\System32\icacls.exe"),
        patch("cyberledger_agent.cli.subprocess.run", return_value=_FakeProc()) as mocked_run,
    ):
        write_agent_env_atomic(env_file, {"CYBERLEDGER_API_KEY": "cl_live_win_acl"})

    assert mocked_run.call_count == 1
    cmd = mocked_run.call_args.args[0]
    assert cmd[0] == r"C:\Windows\System32\icacls.exe"
    assert str(env_file) in cmd
    assert "/inheritance:r" in cmd
    assert "*S-1-5-18:F" in cmd
    assert "*S-1-5-32-544:F" in cmd


def test_windows_non_admin_status_reports_unknown_instead_of_not_installed(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"

    class _DeniedProc:
        returncode = 1
        stdout = ""
        stderr = "ERROR: Access is denied."

    with (
        patch("cyberledger_agent.cli.is_windows", return_value=True),
        patch("cyberledger_agent.config.is_windows", return_value=True),
        patch("cyberledger_agent.cli._is_privileged", return_value=False),
        patch("cyberledger_agent.cli.shutil.which", return_value=r"C:\Windows\System32\schtasks.exe"),
        patch("cyberledger_agent.cli.subprocess.run", return_value=_DeniedProc()),
        patch(
            "cyberledger_agent.cli.httpx.get",
            return_value=_json_response(
                200,
                {"status": "ok", "database": "neondb", "redis": "ok"},
                "https://api.cyberledger.dev/health",
            ),
        ),
    ):
        rc = main_cli(["status", "--env-file", str(env_file)])

    assert rc == 0
    out = capsys.readouterr().out
    assert "unknown (run as Administrator)" in out
    assert "not-installed" not in out


def test_default_firewall_backend_prefers_iptables_on_wsl_and_non_ufw_linux() -> None:
    from cyberledger_agent.config import default_firewall_backend

    with (
        patch("cyberledger_agent.config.is_windows", return_value=False),
        patch("cyberledger_agent.config.platform.release", return_value="6.18.58.1-microsoft-standard-WSL2"),
        patch("cyberledger_agent.config._has_binary", side_effect=lambda name, _fb: name == "iptables"),
    ):
        assert default_firewall_backend() == "iptables"

    with (
        patch("cyberledger_agent.config.is_windows", return_value=False),
        patch("cyberledger_agent.config.platform.release", return_value="6.8.0-generic"),
        patch("cyberledger_agent.config._has_binary", side_effect=lambda name, _fb: name == "iptables"),
    ):
        assert default_firewall_backend() == "iptables"

    with (
        patch("cyberledger_agent.config.is_windows", return_value=False),
        patch("cyberledger_agent.config.platform.release", return_value="6.8.0-generic"),
        patch("cyberledger_agent.config._has_binary", side_effect=lambda name, _fb: name in ("ufw", "iptables")),
    ):
        assert default_firewall_backend() == "ufw"


def test_uninstall_requires_privilege_and_invokes_linux_cleanup(capsys) -> None:
    with patch("cyberledger_agent.cli._is_privileged", return_value=False):
        assert main_cli(["uninstall"]) == 1
        assert "Permission denied" in capsys.readouterr().err

    with (
        patch("cyberledger_agent.cli._is_privileged", return_value=True),
        patch("cyberledger_agent.cli.is_windows", return_value=False),
        patch("cyberledger_agent.setup_host.uninstall_linux_host") as mocked_uninstall,
    ):
        rc = main_cli(["uninstall", "--keep-config"])

    assert rc == 0
    mocked_uninstall.assert_called_once_with(keep_config=True)
    assert "configuration preserved" in capsys.readouterr().out


def test_default_hostname_appends_wsl_and_machine_id_prevents_duplicates(tmp_path: Path) -> None:
    from cyberledger_agent.config import default_host_key, default_hostname

    with (
        patch("cyberledger_agent.config.is_windows", return_value=False),
        patch("cyberledger_agent.config.platform.release", return_value="6.18.58.1-microsoft-standard-WSL2"),
        patch("cyberledger_agent.config.socket.gethostname", return_value="MOHAMED-PC"),
    ):
        assert default_hostname() == "MOHAMED-PC-wsl"

    with (
        patch("cyberledger_agent.config.is_windows", return_value=True),
        patch("cyberledger_agent.config.socket.gethostname", return_value="MOHAMED-PC"),
    ):
        assert default_hostname() == "MOHAMED-PC"

    with patch("cyberledger_agent.config.detect_machine_id", return_value="linux-deadbeef1234"):
        assert default_host_key("server-a") == "linux-deadbeef1234"
        assert default_host_key("server-b") == "linux-deadbeef1234"

    env_file = tmp_path / "agent.env"
    with (
        patch("cyberledger_agent.config.detect_machine_id", return_value="linux-deadbeef1234"),
        patch("sys.stdin", io.StringIO("cl_live_first\n")),
    ):
        assert main_cli(["auth", "--key-stdin", "--hostname", "name-one", "--env-file", str(env_file), "--no-restart"]) == 0
    first_env = load_env_file(env_file)
    assert first_env["CYBERLEDGER_HOST_KEY"] == "linux-deadbeef1234"
    assert first_env["CYBERLEDGER_HOSTNAME"] == "name-one"

    with (
        patch("cyberledger_agent.config.detect_machine_id", return_value="linux-deadbeef1234"),
        patch("sys.stdin", io.StringIO("cl_live_second\n")),
    ):
        assert main_cli(["auth", "--key-stdin", "--hostname", "name-two", "--env-file", str(env_file), "--no-restart"]) == 0
    second_env = load_env_file(env_file)
    assert second_env["CYBERLEDGER_HOST_KEY"] == "linux-deadbeef1234"
    assert second_env["CYBERLEDGER_HOSTNAME"] == "name-two"


def test_python_module_entrypoints_execute_cleanly() -> None:
    import subprocess
    import sys

    for args in (
        ["-m", "cyberledger_agent", "--help"],
        ["-m", "cyberledger_agent.cli", "--help"],
        ["-m", "cyberledger_agent.cli", "run", "--help"],
    ):
        proc = subprocess.run(
            [sys.executable, *args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{args} failed: {proc.stderr}"


def test_run_loads_default_agent_env_written_by_auth(tmp_path: Path) -> None:
    env_file = tmp_path / "agent.env"
    env_file.write_text(
        "CYBERLEDGER_API_URL=https://api.cyberledger.dev\n"
        "CYBERLEDGER_API_KEY=cl_live_from_auth\n"
        "CYBERLEDGER_FIREWALL_BACKEND=dry_run\n",
        encoding="utf-8",
    )
    with (
        patch.dict("os.environ", {}, clear=True),
        patch("cyberledger_agent.cli.DEFAULT_ENV_FILE", str(env_file)),
        patch("cyberledger_agent.cli.SoarAgentClient") as agent_client,
    ):
        exit_code = main_cli(["run"])

    assert exit_code == 0
    config = agent_client.call_args.args[0]
    assert config.api_key == "cl_live_from_auth"


def _start_response(expires_in: int = 600) -> httpx.Response:
    return _json_response(
        200,
        {
            "device_code": "dev_retry",
            "user_code": "RTRY-0001",
            "verification_uri_complete": "https://console.cyberledger.dev/pair?code=RTRY-0001",
            "interval": 1,
            "expires_in": expires_in,
        },
    )


def test_auth_device_code_flow_retries_transient_poll_errors(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    responses = iter(
        [
            _start_response(),
            _json_response(503, {"message": "deploying"}),
            _json_response(200, {"status": "approved", "api_key": "cl_live_after_blip"}),
        ]
    )

    with patch("cyberledger_agent.cli.httpx.post", side_effect=lambda *_a, **_kw: next(responses)):
        rc = main_cli(
            ["auth", "--env-file", str(env_file), "--no-restart"],
            sleep_fn=lambda _s: None,
        )

    assert rc == 0
    assert "retrying" in capsys.readouterr().err
    assert load_env_file(env_file)["CYBERLEDGER_API_KEY"] == "cl_live_after_blip"


def test_auth_device_code_flow_gives_up_when_code_expires_during_outage(tmp_path: Path, capsys) -> None:
    env_file = tmp_path / "agent.env"
    calls = {"poll": 0}

    def fake_post(url: str, *_a: object, **_kw: object) -> httpx.Response:
        if url.endswith("/start"):
            return _start_response(expires_in=3)
        calls["poll"] += 1
        return _json_response(503, {"message": "down"})

    with patch("cyberledger_agent.cli.httpx.post", side_effect=fake_post):
        rc = main_cli(
            ["auth", "--env-file", str(env_file), "--no-restart"],
            sleep_fn=lambda _s: None,
        )

    assert rc == 1
    assert calls["poll"] == 3
    assert "Pairing poll failed" in capsys.readouterr().err
    assert not env_file.exists()
