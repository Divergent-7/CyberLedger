import csv
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import attack_runner
from attack_runner import (
    CSV_HEADER,
    append_csv_row,
    append_jsonl,
    build_notes,
    format_csv_time,
    format_json_time,
)


def test_append_csv_row_writes_header_once_and_flushes_fsyncs(
    tmp_path, monkeypatch
):
    path = tmp_path / "notes.csv"
    fsync_calls = []
    monkeypatch.setattr(
        attack_runner.os, "fsync", lambda fd: fsync_calls.append(fd)
    )

    start = datetime(2026, 12, 20, 9, 5, 12)
    end = datetime(2026, 12, 20, 9, 12, 47)
    append_csv_row(
        path,
        start=start,
        end=end,
        from_ip="192.168.56.101",
        label="port_scan",
        tool_and_command="nmap -sS -T4 --top-ports 1000 192.168.56.102",
        notes="exit code 0",
    )
    assert len(fsync_calls) == 1

    append_csv_row(
        path,
        start=datetime(2026, 12, 20, 11, 0, 1),
        end=datetime(2026, 12, 20, 11, 4, 9),
        from_ip="192.168.56.101",
        label="brute_force",
        tool_and_command="hydra -I -l testuser -P pw.txt ssh://192.168.56.102",
        notes="password found: testuser, exit code 0",
    )
    assert len(fsync_calls) == 2

    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == CSV_HEADER
    assert CSV_HEADER == [
        "start",
        "end",
        "from_ip",
        "label",
        "tool_and_command",
        "notes",
    ]
    assert rows[1] == [
        "2026-12-20 09:05:12",
        "2026-12-20 09:12:47",
        "192.168.56.101",
        "port_scan",
        "nmap -sS -T4 --top-ports 1000 192.168.56.102",
        "exit code 0",
    ]
    assert rows[2] == [
        "2026-12-20 11:00:01",
        "2026-12-20 11:04:09",
        "192.168.56.101",
        "brute_force",
        "hydra -I -l testuser -P pw.txt ssh://192.168.56.102",
        "password found: testuser, exit code 0",
    ]
    assert len(rows) == 3


def test_csv_timestamps_are_second_precision_local_time():
    # Minutes alone would start an attack's label window up to 59 s early, over the
    # browsing row that ends when the attack starts.
    value = datetime(2026, 12, 20, 9, 5, 59, 123456)
    assert format_csv_time(value) == "2026-12-20 09:05:59"


def test_append_jsonl_writes_full_records_and_fsyncs(tmp_path, monkeypatch):
    path = tmp_path / "sessions.jsonl"
    fsync_calls = []
    monkeypatch.setattr(
        attack_runner.os, "fsync", lambda fd: fsync_calls.append(fd)
    )
    start = datetime(2026, 12, 20, 9, 5, 12)
    end = datetime(2026, 12, 20, 9, 12, 47)
    record = {
        "label": "port_scan",
        "start": format_json_time(start),
        "end": format_json_time(end),
        "start_epoch": round(start.timestamp(), 3),
        "end_epoch": round(end.timestamp(), 3),
        "units": ["nmap", "-sS", "192.168.56.102"],
    }
    append_jsonl(path, record)
    append_jsonl(path, {**record, "label": "web_scan"})
    assert len(fsync_calls) == 2

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["units"] == record["units"]
    assert parsed[0]["label"] == "port_scan"
    assert parsed[1]["label"] == "web_scan"
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}",
        parsed[0]["start"],
    )


def test_build_notes_mentions_stopped_exit_code_password_and_timeout():
    stopped = build_notes(
        "port_scan", status="stopped", exit_code=-15, output_text=""
    )
    assert "stopped early" in stopped
    assert "exit code -15" in stopped

    timeout = build_notes(
        "slow_brute_force",
        status="timeout",
        exit_code=-15,
        output_text="",
        timeout_seconds=2700,
    )
    assert "timeout after 2700s" in timeout
    assert "no password found" in timeout

    found = build_notes(
        "brute_force",
        status="completed",
        exit_code=0,
        output_text=(
            "[22][ssh] host: 192.168.56.102   login: testuser   "
            "password: validpass\n"
        ),
        extra={"include_valid_password": True},
    )
    assert "password found: testuser" in found
    assert "exit code 0" in found

    missed = build_notes(
        "brute_force",
        status="completed",
        exit_code=0,
        output_text="",
        extra={"include_valid_password": True},
    )
    assert "no password found" in missed
    assert "expected test password was not reached" in missed


def test_build_notes_error_without_exit_code():
    notes = build_notes(
        "sql_injection",
        status="error",
        exit_code=None,
        error="DVWA login failed",
    )
    assert "error: DVWA login failed" in notes
    assert "exit code" not in notes
