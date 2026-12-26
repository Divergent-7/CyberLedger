import random

import pytest

import attack_runner
from attack_runner import (
    TARGET_IP,
    CommandError,
    ConfigError,
    build_command_plan,
    check_safety,
    load_config,
)
from helpers import fake_ip_runner


def test_target_is_the_expected_constant():
    assert TARGET_IP == "192.168.56.102"
    assert str(attack_runner.LAB_SUBNET) == "192.168.56.0/24"


def test_cli_rejects_target_argument(cfg, config_path):
    parser = attack_runner.build_parser()
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(
            ["--config", str(config_path), "--target", "10.0.0.1"]
        )
    assert excinfo.value.code == 2


def test_cli_rejects_target_argument_in_main(cfg, config_path):
    with pytest.raises(SystemExit) as excinfo:
        attack_runner.main(
            ["--config", str(config_path), "--target", "10.0.0.1"]
        )
    assert excinfo.value.code == 2


@pytest.mark.parametrize(
    "raw",
    [
        {"target": "10.0.0.1"},
        {"target_ip": "10.0.0.1"},
        {"host": "10.0.0.1"},
        {"victim": "10.0.0.1"},
        {"ssh": {"target": "10.0.0.1"}},
        {"dvwa": {"base_path": "/DVWA", "host": "evil.example"}},
    ],
)
def test_config_rejects_target_or_host_keys(write_config, raw):
    path = write_config(raw)
    with pytest.raises(ConfigError, match=r"fixed to 192\.168\.56\.102"):
        load_config(path)


@pytest.mark.parametrize(
    "base_path",
    [
        "@evil.example",
        "//evil.example",
        "http://evil.example",
        "/DVWA?x=1",
        "/DVWA#frag",
        "/DVWA/../../etc",
        "DVWA",
        "",
        "/DVWA/../other",
        "/DVWA path",
    ],
)
def test_dvwa_base_path_cannot_smuggle_a_host_or_query(write_config, base_path):
    path = write_config({"dvwa": {"base_path": base_path}})
    with pytest.raises(ConfigError, match="dvwa.base_path"):
        load_config(path)


def test_environment_cannot_override_target(monkeypatch, cfg, tmp_path):
    for name in (
        "TARGET",
        "TARGET_IP",
        "CYBERLEDGER_TARGET",
        "VICTIM_IP",
        "HOST",
        "LAB_TARGET",
    ):
        monkeypatch.setenv(name, "10.9.9.9")

    rng = random.Random(7)
    port_argv = attack_runner.build_port_scan_argv(rng)
    sql_argv = attack_runner.build_sql_injection_argv(
        cfg, rng, "PHPSESSID=abc", tmp_path / "run"
    )
    web_argv = attack_runner.build_web_scan_plan(
        cfg, rng, tmp_path / "run", which=lambda tool: f"/usr/bin/{tool}"
    ).argv
    brute = attack_runner.build_brute_force_plan(cfg, rng, tmp_path / "run")
    slow = attack_runner.build_slow_brute_force_plan(
        cfg, rng, tmp_path / "run"
    )

    for argv in (port_argv, sql_argv, web_argv, brute.argv, slow.argv):
        joined = " ".join(argv)
        assert "192.168.56.102" in joined
        assert "10.9.9.9" not in joined
    assert TARGET_IP == "192.168.56.102"

    runner, calls = fake_ip_runner()
    report = check_safety(ip_runner=runner, probe=lambda _ip, port: port == 22)
    assert report.target_ip == "192.168.56.102"
    assert ["ip", "route", "get", "192.168.56.102"] in calls


def test_configured_base_path_is_joined_to_constant_host(
    write_config, tmp_path
):
    path = write_config({"dvwa": {"base_path": "/dvwa-custom/"}})
    cfg = load_config(path)
    assert cfg.dvwa.base_path == "/dvwa-custom"
    argv = attack_runner.build_sql_injection_argv(
        cfg, random.Random(1), "PHPSESSID=abc", tmp_path / "run"
    )
    url = argv[argv.index("-u") + 1]
    assert url == (
        "http://192.168.56.102/dvwa-custom/vulnerabilities/sqli/"
        "?id=1&Submit=Submit"
    )


def test_dry_run_sql_uses_placeholder_not_a_host(cfg, tmp_path):
    plan = build_command_plan(
        "sql_injection",
        cfg,
        random.Random(1),
        tmp_path / "run",
        dry_run=True,
    )
    assert any("PHPSESSID=<session>" in part for part in plan.argv)
    assert plan.argv[plan.argv.index("-u") + 1].startswith(
        "http://192.168.56.102/"
    )


def test_sql_real_run_requires_login_cookie(cfg, tmp_path):
    with pytest.raises(CommandError, match="cookie"):
        build_command_plan(
            "sql_injection", cfg, random.Random(1), tmp_path / "run"
        )


def test_dvwa_at_the_site_root(write_config, tmp_path):
    cfg = load_config(write_config({"dvwa": {"base_path": "/"}}))
    argv = attack_runner.build_sql_injection_argv(
        cfg, random.Random(1), "PHPSESSID=abc", tmp_path / "run"
    )
    assert argv[argv.index("-u") + 1] == (
        "http://192.168.56.102/vulnerabilities/sqli/?id=1&Submit=Submit"
    )
