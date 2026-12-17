import random
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import attack_runner


def make_state():
    return attack_runner._empty_state()


def simulate_days(cfg, *, days=3, seed=1234, start=None):
    rng = random.Random(seed)
    state = make_state()
    scheduler = attack_runner.LabScheduler(cfg, state, rng)
    now = start or datetime(2026, 12, 20, 0, 0, 0)
    sessions = []
    for _ in range(days):
        day = now.date()
        midnight = datetime.combine(day + timedelta(days=1), datetime.min.time())
        for _ in range(50):
            nxt = scheduler.next_session(now)
            if nxt is None:
                break
            end = nxt.start_at + timedelta(
                seconds=cfg.estimated_durations_seconds[nxt.label]
            )
            sessions.append((nxt, end))
            attack_runner.record_session(state, nxt.label, nxt.start_at, end)
            now = end
        else:
            pytest.fail("scheduler never finished the day")
        assert scheduler.next_session(now) is None
        now = midnight
    return sessions, state


def fake_ip_runner(
    *,
    addresses=(
        "2: eth1    inet 192.168.56.101/24 brd 192.168.56.255 "
        "scope global eth1\n"
    ),
    route=(
        "192.168.56.102 dev eth1 src 192.168.56.101 uid 1000\n"
        "    cache\n"
    ),
    default="default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100\n",
):
    calls = []

    def runner(argv):
        argv = list(argv)
        calls.append(argv)
        if argv[:4] == ["ip", "-o", "-4", "addr"]:
            return addresses
        if argv[:3] == ["ip", "route", "get"]:
            return route
        if argv[:4] == ["ip", "-4", "route", "show"]:
            return default
        raise AssertionError(f"unexpected ip command: {argv}")

    return runner, calls


def write_config(tmp_path: Path, raw: dict) -> Path:
    import json

    path = tmp_path / "config.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def minimal_config_raw(tmp_path: Path, wordlist: Path, web_wordlist: Path, **over):
    raw = {
        "end_time": None,
        "ssh": {
            "usernames": ["testuser", "admin", "ubuntu"],
            "wordlist": str(wordlist),
            "valid_password": "validpass",
            "brute_password_min": 5,
            "brute_password_max": 10,
            "slow_password_count": 8,
            "threads": [2, 4],
        },
        "web": {
            "gobuster_wordlist": str(web_wordlist),
            "threads": [5, 10],
        },
        "output": {
            "notes_csv": str(tmp_path / "notes.csv"),
            "jsonl_log": str(tmp_path / "sessions.jsonl"),
            "state_file": str(tmp_path / "state.json"),
            "session_log_dir": str(tmp_path / "session_logs"),
        },
    }
    raw.update(over)
    return raw
