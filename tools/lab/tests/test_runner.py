import csv
import json
import random
import re
import subprocess
import threading
from dataclasses import replace
from datetime import datetime, timedelta

import pytest

import attack_runner
from attack_runner import (
    LABELS,
    DvwaError,
    LabRunner,
    SafetyError,
    SafetyReport,
    dry_run,
    save_state,
)
from helpers import make_state

REPORT = SafetyReport(
    interface="eth1",
    attacker_ip="192.168.56.101",
    route_output="192.168.56.102 dev eth1 src 192.168.56.101",
    reached_by="TCP 22",
)


class FakeProc:
    def __init__(self, returncode=None):
        self.returncode = returncode
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode if self.returncode is not None else 0


def make_runner(
    cfg,
    *,
    popen,
    stop_event=None,
    monotonic=None,
    clock=None,
    safety_checker=None,
):
    state = make_state()
    return (
        LabRunner(
            cfg,
            state,
            random.Random(1),
            clock=clock,
            monotonic=monotonic,
            stop_event=stop_event,
            popen=popen,
            safety_checker=safety_checker or (lambda: REPORT),
            which=lambda tool: f"/usr/bin/{tool}",
            log=lambda message: None,
        ),
        state,
    )


def test_clean_shutdown_kills_child_and_writes_stopped_row(cfg):
    popen_calls = []

    def fake_popen(*args, **kwargs):
        proc = FakeProc(returncode=None)
        popen_calls.append((args, kwargs, proc))
        return proc

    stop_event = threading.Event()
    stop_event.set()
    runner, state = make_runner(
        cfg, popen=fake_popen, stop_event=stop_event
    )
    record = runner.run_once("port_scan")

    assert stop_event.is_set()
    args, kwargs, proc = popen_calls[0]
    assert isinstance(args[0], list)
    assert args[0][0] == "nmap"
    assert kwargs["shell"] is False
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["start_new_session"] is True
    assert proc.terminated is True

    assert record["status"] == "stopped"
    assert record["stopped"] is True
    assert record["timed_out"] is False
    assert "stopped early" in record["notes"]
    assert "exit code -15" in record["notes"]
    assert record["from_ip"] == "192.168.56.101"
    assert record["target_ip"] == "192.168.56.102"
    assert record["exit_code"] == -15
    assert record["argv"][0] == "nmap"
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}",
        record["start"],
    )
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}",
        record["end"],
    )

    with cfg.output.notes_csv.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == attack_runner.CSV_HEADER
    assert len(rows) == 2
    assert rows[1][2] == "192.168.56.101"
    assert rows[1][3] == "port_scan"
    assert rows[1][4].startswith("nmap ")
    assert "stopped early" in rows[1][5]

    json_lines = cfg.output.jsonl_log.read_text(encoding="utf-8").splitlines()
    assert len(json_lines) == 1
    logged = json.loads(json_lines[0])
    assert logged["status"] == "stopped"
    assert logged["argv"] == record["argv"]
    assert "stopped early" in logged["notes"]

    assert state["days"][next(iter(state["days"]))] == {"port_scan": 1}
    assert cfg.output.state_file.exists()


def test_timeout_kills_child_and_records_timeout(cfg):
    popen_calls = []

    def fake_popen(*args, **kwargs):
        proc = FakeProc(returncode=None)
        popen_calls.append(proc)
        return proc

    ticks = iter(range(0, 10_000_000, 1000))
    runner, _ = make_runner(
        cfg, popen=fake_popen, monotonic=lambda: next(ticks)
    )
    record = runner.run_once("port_scan")
    assert popen_calls[0].terminated is True
    assert record["status"] == "timeout"
    assert record["timed_out"] is True
    assert "timeout after 900s (killed)" in record["notes"]
    with cfg.output.notes_csv.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert "timeout after 900s" in rows[1][5]


def test_completed_session_records_exit_code_and_password_found(cfg):
    def fake_popen(*args, **kwargs):
        proc = FakeProc(returncode=0)
        # Write hydra-like output into the stdout log passed by the runner.
        kwargs["stdout"].write(
            b"[22][ssh] host: 192.168.56.102   login: testuser   "
            b"password: validpass\n"
        )
        return proc

    runner, state = make_runner(cfg, popen=fake_popen)
    record = runner.run_once("brute_force")
    assert record["status"] == "completed"
    assert record["exit_code"] == 0
    assert "password found: testuser" in record["notes"]
    assert "exit code 0" in record["notes"]
    assert len(record["argv"]) > 1
    assert set(record["extra"]["usernames"]) <= set(cfg.ssh.usernames)
    day = next(iter(state["days"]))
    assert state["days"][day] == {"brute_force": 1}


def test_sql_injection_logs_in_before_running_sqlmap(cfg, monkeypatch):
    calls = []

    def fake_login(dvwa_cfg):
        calls.append(("login", dvwa_cfg.base_path))
        return "PHPSESSID=session-xyz"

    def fake_popen(argv, **kwargs):
        calls.append(("popen", list(argv)))
        return FakeProc(returncode=0)

    monkeypatch.setattr(attack_runner, "dvwa_login", fake_login)
    runner, state = make_runner(cfg, popen=fake_popen)
    record = runner.run_once("sql_injection")
    assert calls[0] == ("login", "/DVWA")
    argv = record["argv"]
    assert argv[0] == "sqlmap"
    assert "--cookie=PHPSESSID=session-xyz" in argv
    assert record["status"] == "completed"
    assert state["days"][next(iter(state["days"]))]["sql_injection"] == 1


def test_preparation_failure_still_writes_an_honest_error_row(
    cfg, monkeypatch
):
    def fail_login(dvwa_cfg):
        raise DvwaError("DVWA login failed: bad credentials")

    popen_called = []

    def fake_popen(*args, **kwargs):
        popen_called.append(True)
        return FakeProc(returncode=0)

    monkeypatch.setattr(attack_runner, "dvwa_login", fail_login)
    runner, state = make_runner(cfg, popen=fake_popen)
    record = runner.run_once("sql_injection")
    assert popen_called == []
    assert record["status"] == "error"
    assert "DVWA login failed" in record["notes"]
    assert record["argv"] == []
    with cfg.output.notes_csv.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert len(rows) == 2
    assert "error: DVWA login failed" in rows[1][5]
    assert state["sessions_recorded"] == 1


def test_run_refuses_at_startup_when_safety_fails(cfg):
    def fail_safety():
        raise SafetyError("target 192.168.56.102 did not answer on TCP 22 or 80")

    runner, _ = make_runner(
        cfg,
        popen=lambda *a, **k: FakeProc(returncode=0),
        safety_checker=fail_safety,
    )
    assert runner.run() == 1
    assert not cfg.output.notes_csv.exists()


def test_run_fails_loudly_when_end_time_is_already_past(cfg, capsys):
    """An unattended start with a stale end_time must not look like a finished run."""
    now = datetime(2026, 12, 26, 9, 0)
    runner, _ = make_runner(
        cfg, popen=lambda *a, **k: FakeProc(returncode=0), clock=lambda: now
    )

    assert runner.run(end_time=now - timedelta(days=3)) == 1
    assert "end_time 2026-12-23 09:00:00 is already in the past" in capsys.readouterr().err
    assert not cfg.output.notes_csv.exists()


def test_main_refuses_once_when_safety_check_fails(
    config_path, monkeypatch, capsys
):
    monkeypatch.setattr(attack_runner, "validate_environment", lambda cfg: [])

    def fail_safety(**kwargs):
        raise SafetyError("no IPv4 address in 192.168.56.0/24 found")

    monkeypatch.setattr(attack_runner, "check_safety", fail_safety)
    code = attack_runner.main(
        ["--config", str(config_path), "--once", "port_scan"]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "safety check failed" in captured.err
    assert "192.168.56.0/24" in captured.err
    assert not (config_path.parent / "notes.csv").exists()
    assert not (config_path.parent / "sessions.jsonl").exists()
    assert not (config_path.parent / "state.json").exists()


def test_main_once_reports_the_session_status_in_output_and_exit_code(
    config_path, monkeypatch, capsys
):
    monkeypatch.setattr(attack_runner, "validate_environment", lambda cfg: [])
    monkeypatch.setattr(attack_runner, "check_safety", lambda **kwargs: REPORT)
    monkeypatch.setattr(
        attack_runner.shutil, "which", lambda tool: f"/usr/bin/{tool}"
    )
    monkeypatch.setattr(
        attack_runner.subprocess, "Popen", lambda *a, **k: FakeProc(returncode=0)
    )

    def fail_login(dvwa_cfg):
        raise DvwaError("DVWA login failed: bad credentials")

    monkeypatch.setattr(attack_runner, "dvwa_login", fail_login)

    failed = attack_runner.main(
        ["--config", str(config_path), "--once", "sql_injection"]
    )
    failed_out = capsys.readouterr().out
    assert failed == 1
    assert failed_out.startswith("error sql_injection: ")
    assert "DVWA login failed" in failed_out

    completed = attack_runner.main(
        ["--config", str(config_path), "--once", "port_scan"]
    )
    assert completed == 0
    assert capsys.readouterr().out.startswith("completed port_scan: ")


def test_main_fails_early_when_tools_are_missing(
    config_path, monkeypatch, capsys
):
    monkeypatch.setattr(attack_runner.shutil, "which", lambda tool: None)

    def must_not_check_safety():
        raise AssertionError("safety check should not run when tools are missing")

    monkeypatch.setattr(attack_runner, "check_safety", must_not_check_safety)
    code = attack_runner.main(
        ["--config", str(config_path), "--once", "port_scan"]
    )
    assert code == 1
    captured = capsys.readouterr()
    for text in ("nmap", "hydra", "sqlmap", "ffuf or nikto", "nothing was executed"):
        assert text in captured.err
    assert not (config_path.parent / "notes.csv").exists()


def test_main_fails_early_when_wordlist_is_missing(
    config_path, monkeypatch, capsys, tmp_path
):
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    raw["ssh"]["wordlist"] = str(tmp_path / "missing-rockyou.txt")
    config_path.write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.setattr(
        attack_runner.shutil, "which", lambda tool: f"/usr/bin/{tool}"
    )
    code = attack_runner.main(
        ["--config", str(config_path), "--once", "port_scan"]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "missing-rockyou.txt" in captured.err
    assert "ssh.wordlist" in captured.err
    assert not (config_path.parent / "notes.csv").exists()


def test_dry_run_prints_schedule_and_commands_without_side_effects(
    config_path, monkeypatch, capsys
):
    def must_not_validate(cfg):
        raise AssertionError("dry run must not validate or execute tools")

    monkeypatch.setattr(attack_runner, "validate_environment", must_not_validate)
    code = attack_runner.main(["--config", str(config_path), "--dry-run"])
    assert code == 0
    out = capsys.readouterr().out
    assert "dry run against 192.168.56.102" in out
    assert "nothing executed" in out
    for label in LABELS:
        assert label in out
    assert "nmap" in out
    assert "hydra" in out
    assert "sqlmap" in out
    assert "PHPSESSID=<session>" in out
    assert any(tool in out for tool in attack_runner.WEB_SCAN_TOOLS)
    assert "192.168.56.101" not in out
    for name in ("notes.csv", "sessions.jsonl", "state.json", "session_logs"):
        assert not (config_path.parent / name).exists()


def test_dry_run_respects_resume_counts_and_gap(cfg):
    start = datetime(2026, 12, 20, 10, 0)
    last_end = datetime(2026, 12, 20, 9, 0)
    state = make_state()
    state["days"]["2026-12-20"] = {
        "port_scan": 2,
        "brute_force": 0,
        "slow_brute_force": 0,
        "sql_injection": 0,
        "web_scan": 1,
    }
    state["last_end_epoch"] = last_end.timestamp()
    cfg = replace(
        cfg,
        schedule=replace(
            cfg.schedule, end_time=datetime(2026, 12, 20, 23, 59)
        ),
    )
    save_state(cfg.output.state_file, state)

    lines = []
    rc = dry_run(
        cfg, random.Random(9), now=start, print_fn=lines.append
    )
    assert rc == 0
    scheduled = [
        line
        for line in lines
        if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", line)
    ]
    assert len(scheduled) == 7
    labels = [line.split()[2] for line in scheduled]
    assert "port_scan" not in labels
    assert labels.count("web_scan") == 1
    for label in ("brute_force", "slow_brute_force", "sql_injection"):
        assert labels.count(label) == 2
    first_time = datetime.strptime(
        " ".join(scheduled[0].split()[:2]), "%Y-%m-%d %H:%M:%S"
    )
    assert first_time >= last_end + timedelta(minutes=65)
    # The dry run must not touch the real state or append notes.
    stored = json.loads(cfg.output.state_file.read_text(encoding="utf-8"))
    assert stored["days"]["2026-12-20"]["port_scan"] == 2
    assert stored["sessions_recorded"] == 0
    assert not cfg.output.notes_csv.exists()
    assert not cfg.output.jsonl_log.exists()


@pytest.mark.parametrize("seed", range(1, 6))
def test_dry_run_jitters_each_new_days_first_start(cfg, seed):
    # Days 2 and 3 finish by mid-afternoon, so last_end + gap lands before
    # the next midnight; the first session must not snap to 00:00:00.
    lines = []
    dry_run(
        cfg,
        random.Random(seed),
        now=datetime(2026, 12, 20, 9, 0),
        print_fn=lines.append,
    )
    firsts = {}
    for line in lines:
        if re.match(r"^\d{4}-\d{2}-\d{2} ", line):
            start = datetime.strptime(" ".join(line.split()[:2]), "%Y-%m-%d %H:%M:%S")
            firsts.setdefault(start.date(), start)
    assert len(firsts) == 4
    max_gap = timedelta(seconds=cfg.schedule.max_gap_seconds)
    for day, start in list(firsts.items())[1:]:
        midnight = datetime.combine(day, datetime.min.time())
        assert midnight < start <= midnight + max_gap


class SimClock:
    """Fake wall clock plus a stop event whose wait() advances simulated time."""

    def __init__(self, start):
        self.start = start
        self.now = start
        self._stopped = False

    def __call__(self):
        return self.now

    def monotonic(self):
        return (self.now - self.start).total_seconds()

    # stop_event interface used by LabRunner
    def is_set(self):
        return self._stopped

    def set(self):
        self._stopped = True

    def wait(self, timeout=None):
        self.now += timedelta(seconds=timeout or 0.5)
        return self._stopped


def test_run_retries_instead_of_exiting_when_safety_fails_mid_run(cfg):
    """A failed safety check after startup skips the slot and retries later.

    Nothing runs while the check is failing, and the multi-day run keeps going.
    """
    clock = SimClock(datetime(2026, 12, 20, 8, 0))
    calls = {"n": 0}

    def flaky_safety():
        calls["n"] += 1
        if calls["n"] == 2:
            raise SafetyError("target 192.168.56.102 did not answer on TCP 22 or 80")
        return REPORT

    popen_calls = []

    def fake_popen(*args, **kwargs):
        popen_calls.append(clock.now)
        return FakeProc(returncode=0)

    runner, _state = make_runner(
        cfg,
        popen=fake_popen,
        stop_event=clock,
        monotonic=clock.monotonic,
        clock=clock,
        safety_checker=flaky_safety,
    )
    code = runner.run(end_time=clock.start + timedelta(hours=6))

    assert code == 0
    assert calls["n"] >= 3  # startup, the failed mid-run check, a later success
    assert popen_calls, "the run should continue after the failed check"
