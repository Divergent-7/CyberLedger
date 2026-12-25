import csv
import random
import re
from collections import defaultdict

import pytest

import attack_runner
from attack_runner import TARGET_IP, build_command_plan
from helpers import simulate_days
from test_runner import REPORT, FakeProc

PACED = ("port_scan", "brute_force", "sql_injection", "web_scan")
# A slow session must give the training table many ingest batches (one every
# few seconds), so it lasts at least 5 minutes.
SLOW_MIN_SECONDS = 5 * 60


def plan(cfg, tmp_path, label, pace, seed=0, which=None):
    return build_command_plan(
        label,
        cfg,
        random.Random(seed),
        tmp_path / f"{label}-{pace}-{seed}",
        pace=pace,
        dvwa_cookie="PHPSESSID=abc",
        which=which or (lambda tool: f"/usr/bin/{tool}"),
    )


def value(argv, name):
    return argv[argv.index(name) + 1]


def minutes(text):
    match = re.fullmatch(r"(\d+)m", text)
    assert match, text
    return int(match.group(1))


def test_each_paced_label_runs_once_fast_and_once_slow_per_day(cfg):
    sessions, _ = simulate_days(cfg, days=3)
    paces = defaultdict(list)
    for nxt, _end in sessions:
        if nxt.label in PACED:
            paces[(nxt.start_at.date(), nxt.label)].append(nxt.pace)
    assert len(paces) == 3 * len(PACED)
    assert all(sorted(seen) == ["fast", "slow"] for seen in paces.values())


@pytest.mark.parametrize("seed", range(30))
def test_slow_port_scan_lasts_5_minutes_and_ends_before_the_timeout(
    cfg, tmp_path, seed
):
    argv = plan(cfg, tmp_path, "port_scan", "slow", seed).argv
    assert argv[0] == "nmap" and argv[-1] == TARGET_IP
    ports = value(argv, "-p")
    assert ports == "1-1024"
    delay_ms = int(value(argv, "--scan-delay").removesuffix("ms"))
    assert value(argv, "--max-retries") == "0"
    assert 1024 * delay_ms / 1000 >= SLOW_MIN_SECONDS
    host_timeout = minutes(value(argv, "--host-timeout")) * 60
    assert host_timeout < cfg.timeouts_seconds["port_scan"]


def test_fast_port_scan_has_no_scan_delay(cfg, tmp_path):
    for seed in range(30):
        assert "--scan-delay" not in plan(cfg, tmp_path, "port_scan", "fast", seed).argv


@pytest.mark.parametrize("seed", range(30))
def test_slow_brute_force_spaces_attempts_and_fits_the_timeout(cfg, tmp_path, seed):
    result = plan(cfg, tmp_path, "brute_force", "slow", seed)
    argv = result.argv
    assert argv[-1] == f"ssh://{TARGET_IP}"
    assert value(argv, "-t") == "1"
    assert "-f" in argv
    wait = int(value(argv, "-W"))
    passwords = len(
        result.files[
            tmp_path / f"brute_force-slow-{seed}" / "brute_force_passwords.txt"
        ].splitlines()
    )
    count = passwords * len(result.extra["usernames"])
    assert count * wait >= SLOW_MIN_SECONDS
    # sshd adds a few seconds to every failed attempt.
    assert count * (wait + 3) < cfg.timeouts_seconds["brute_force"]
    # Still many attempts a minute, unlike slow_brute_force's one.
    assert wait < 60 // 4


def test_slow_sql_injection_is_one_thread_with_a_delay(cfg, tmp_path):
    argv = plan(cfg, tmp_path, "sql_injection", "slow").argv
    assert "--threads=1" in argv
    delays = [
        int(part.removeprefix("--delay="))
        for part in argv
        if part.startswith("--delay=")
    ]
    assert len(delays) == 1 and delays[0] >= 3
    assert not any(
        part.startswith("--delay=")
        for part in plan(cfg, tmp_path, "sql_injection", "fast").argv
    )


def test_slow_web_scan_paces_gobuster_and_nikto(cfg, tmp_path):
    gobuster = plan(cfg, tmp_path, "web_scan", "slow").argv
    assert value(gobuster, "-t") == "1"
    assert value(gobuster, "--delay").endswith("ms")

    nikto = plan(
        cfg,
        tmp_path,
        "web_scan",
        "slow",
        which=lambda tool: "/usr/bin/nikto" if tool == "nikto" else None,
    ).argv
    assert nikto[0] == "nikto"
    assert value(nikto, "-Pause") == "1"
    assert (
        int(value(nikto, "-maxtime").removesuffix("s"))
        < cfg.timeouts_seconds["web_scan"]
    )


def test_plan_records_its_pace_and_slow_brute_force_is_always_slow(cfg, tmp_path):
    for label in PACED:
        for pace in ("fast", "slow"):
            assert plan(cfg, tmp_path, label, pace).extra["pace"] == pace
    assert plan(cfg, tmp_path, "slow_brute_force", "fast").extra["pace"] == "slow"


def test_main_once_slow_runs_the_slow_version_and_notes_it(
    config_path, cfg, monkeypatch, capsys
):
    monkeypatch.setattr(attack_runner, "validate_environment", lambda cfg: [])
    monkeypatch.setattr(attack_runner, "check_safety", lambda **kwargs: REPORT)
    monkeypatch.setattr(attack_runner.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(
        attack_runner.subprocess, "Popen", lambda *a, **k: FakeProc(returncode=0)
    )

    code = attack_runner.main(
        ["--config", str(config_path), "--once", "port_scan", "--slow"]
    )

    assert code == 0
    capsys.readouterr()
    with cfg.output.notes_csv.open(encoding="utf-8") as handle:
        (row,) = list(csv.DictReader(handle))
    assert "--scan-delay" in row["tool_and_command"]
    assert row["notes"].startswith("slow run")


def test_slow_needs_once(config_path):
    with pytest.raises(SystemExit) as exc:
        attack_runner.main(["--config", str(config_path), "--slow"])
    assert exc.value.code == 2
