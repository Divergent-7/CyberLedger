import json
import re
import time

import pytest

import attack_runner
from attack_runner import LABELS, validate_environment


def set_config(config_path, **sections):
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    for key, value in sections.items():
        raw[key] = value
    config_path.write_text(json.dumps(raw), encoding="utf-8")


def outputs(config_path):
    return [
        config_path.parent / name
        for name in ("notes.csv", "sessions.jsonl", "state.json", "session_logs")
    ]


def test_block_mode_refuses_to_run_without_root(config_path, monkeypatch, capsys):
    monkeypatch.setattr(attack_runner, "_running_as_root", lambda: False)

    def must_not_run(*args, **kwargs):
        raise AssertionError("nothing may run without root")

    monkeypatch.setattr(attack_runner, "check_safety", must_not_run)
    monkeypatch.setattr(attack_runner.subprocess, "Popen", must_not_run)
    code = attack_runner.main(["--config", str(config_path), "--block", "train"])
    assert code == 1
    assert "block mode needs root" in capsys.readouterr().err
    assert not any(path.exists() for path in outputs(config_path))


def test_block_dry_run_prints_the_plan_and_changes_nothing(config_path, monkeypatch, capsys):
    def must_not_run(*args, **kwargs):
        raise AssertionError("a dry run must not validate or execute anything")

    monkeypatch.setattr(attack_runner, "validate_environment", must_not_run)
    monkeypatch.setattr(attack_runner.subprocess, "Popen", must_not_run)
    code = attack_runner.main(["--config", str(config_path), "--block", "train", "--dry-run"])
    assert code == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "block train dry run against 192.168.56.102; nothing will be executed"
    sessions = [line for line in lines if re.match(r"^\w+ +(fast|slow)? +192\.168\.56\.\d+ ", line)]
    assert len(sessions) == 76
    addresses = [re.search(r"192\.168\.56\.\d+", line).group() for line in sessions]
    assert len(set(addresses)) == 76
    scans = [line for line in sessions if line.startswith("port_scan")]
    assert all(re.search(r"(no browse|browse \d+ min) +nmap ", line) for line in scans)
    users = [line for line in sessions if line.startswith("normal")]
    assert len(users) == 16
    assert all(re.search(r"think [\d.]+s, \d+ pages, misses \d+%", line) for line in users)
    assert sum("ssh admin" in line for line in users) == 6
    counts = ", ".join(f"{label} 12" for label in LABELS)
    assert f"sessions: {counts}, normal 16" in lines
    assert "addresses: 76 used, 140 free of 140 in block.address_pool" in lines
    assert not any(path.exists() for path in outputs(config_path))


def test_block_dry_run_caps_brute_force_at_4_hydra_threads(config_path, capsys):
    set_config(
        config_path,
        ssh={**json.loads(config_path.read_text())["ssh"], "threads": [8, 16]},
    )
    attack_runner.main(["--config", str(config_path), "--block", "test", "--dry-run"])
    hydra_threads = [
        int(match)
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("brute_force ")
        for match in re.findall(r" -t (\d+)", line)
    ]
    assert len(hydra_threads) == 8
    assert max(hydra_threads) <= 4


def test_block_dry_run_skips_addresses_used_in_the_last_70_minutes(config_path, capsys):
    pool = [f"192.168.56.{n}" for n in range(115, 255)]
    recent = {address: time.time() - 3600 for address in pool[:100]}
    state = {**attack_runner._empty_state(), attack_runner.ADDRESS_STATE_KEY: recent}
    (config_path.parent / "state.json").write_text(json.dumps(state), encoding="utf-8")
    code = attack_runner.main(["--config", str(config_path), "--block", "test", "--dry-run"])
    captured = capsys.readouterr()
    assert code == 1
    assert "needs 52 addresses but only 40" in captured.err
    assert "12 missing" in captured.err


def test_block_mode_checks_its_tools_and_the_ssh_password(cfg):
    from dataclasses import replace

    no_password = replace(cfg, ssh=replace(cfg.ssh, valid_password=None))
    found = {"nmap", "hydra", "sqlmap", "gobuster", "ip"}
    problems = validate_environment(
        no_password, which=lambda tool: tool if tool in found else None, block=True
    )
    text = "\n".join(problems)
    assert "sshpass on PATH: sudo apt install -y sshpass" in text
    assert "curl on PATH: sudo apt install -y curl" in text
    assert "ping on PATH: sudo apt install -y iputils-ping" in text
    assert "ssh.valid_password" in text
    assert validate_environment(no_password, which=lambda tool: tool) == []


@pytest.mark.parametrize("other", [["--once", "port_scan"], ["--slow"]])
def test_block_does_not_combine_with_once_or_slow(config_path, other):
    with pytest.raises(SystemExit) as excinfo:
        attack_runner.main(["--config", str(config_path), "--block", "train", *other])
    assert excinfo.value.code == 2


def test_a_second_block_refuses_to_start_while_one_runs(config_path, monkeypatch, capsys):
    import fcntl

    monkeypatch.setattr(attack_runner, "_running_as_root", lambda: True)
    monkeypatch.setattr(attack_runner, "validate_environment", lambda *a, **k: [])

    def must_not_run(*args, **kwargs):
        raise AssertionError("a second block must not touch the network")

    monkeypatch.setattr(attack_runner, "check_safety", must_not_run)
    monkeypatch.setattr(attack_runner.subprocess, "Popen", must_not_run)
    with (config_path.parent / "state.json.lock").open("w") as running:
        fcntl.flock(running, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code = attack_runner.main(["--config", str(config_path), "--block", "train"])
    assert code == 1
    assert "another block is running" in capsys.readouterr().err
