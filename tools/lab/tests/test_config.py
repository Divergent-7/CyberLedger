import json
from datetime import datetime
from pathlib import Path

import pytest

import attack_runner
from attack_runner import KALI_WEB_WORDLISTS, ConfigError, load_config


def test_defaults_from_empty_config(write_config, tmp_path):
    path = write_config({})
    cfg = load_config(path)
    assert cfg.schedule.end_time is None
    assert cfg.schedule.sessions_per_label_per_day == 2
    assert cfg.schedule.min_gap_seconds == 65 * 60
    assert cfg.schedule.max_gap_seconds == 110 * 60
    assert cfg.dvwa.base_path == "/DVWA"
    assert cfg.dvwa.username == "admin"
    assert cfg.dvwa.password == "password"
    assert str(cfg.ssh.wordlist) == "/usr/share/wordlists/rockyou.txt"
    assert [str(path) for path in cfg.web.wordlists] == list(KALI_WEB_WORDLISTS)
    assert cfg.output.notes_csv == tmp_path / "notes.csv"
    assert cfg.output.jsonl_log == tmp_path / "sessions.jsonl"
    assert cfg.output.state_file == tmp_path / "state.json"
    assert cfg.output.session_log_dir == tmp_path / "session_logs"
    assert cfg.timeouts_seconds["slow_brute_force"] == 60 * 60
    assert cfg.estimated_durations_seconds["slow_brute_force"] == 45 * 60


def test_example_config_loads_and_covers_required_fields():
    example = Path(__file__).resolve().parents[1] / "config.example.json"
    cfg = load_config(example)
    assert cfg.schedule.end_time is None  # a dated example goes stale and stops the run
    assert cfg.dvwa.base_path == "/DVWA"
    assert cfg.schedule.min_gap_seconds == 65 * 60
    assert set(cfg.timeouts_seconds) == set(attack_runner.LABELS)


def test_missing_and_invalid_config_files(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid JSON"):
        load_config(bad)
    list_root = tmp_path / "list.json"
    list_root.write_text("[]", encoding="utf-8")
    with pytest.raises(ConfigError, match="root"):
        load_config(list_root)


def test_relative_paths_resolve_against_config_directory(
    tmp_path, write_config
):
    path = write_config(
        {
            "ssh": {"wordlist": "lists/rockyou.txt"},
            "web": {"wordlists": ["lists/common.txt"]},
            "output": {
                "notes_csv": "out/notes.csv",
                "jsonl_log": "out/sessions.jsonl",
                "state_file": "out/state.json",
                "session_log_dir": "out/logs",
            },
        }
    )
    cfg = load_config(path)
    assert cfg.ssh.wordlist == tmp_path / "lists" / "rockyou.txt"
    assert cfg.web.wordlists == (tmp_path / "lists" / "common.txt",)
    assert cfg.output.notes_csv == tmp_path / "out" / "notes.csv"
    assert cfg.output.jsonl_log == tmp_path / "out" / "sessions.jsonl"
    assert cfg.output.state_file == tmp_path / "out" / "state.json"
    assert cfg.output.session_log_dir == tmp_path / "out" / "logs"


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        ({"schedule": {"min_gap_minutes": 60}}, "min_gap_minutes"),
        ({"schedule": {"sessions_per_label_per_day": 1}}, "sessions_per_label"),
        (
            {"schedule": {"min_gap_minutes": 90, "max_gap_minutes": 80}},
            "max_gap_minutes",
        ),
        ({"end_time": "2026-12-23T18:00:00+02:00"}, "timezone"),
        ({"end_time": "2026-12-23T18:00:00Z"}, "timezone"),
        ({"end_time": "tomorrow"}, "end_time"),
        ({"ssh": {"usernames": []}}, "usernames"),
        ({"ssh": {"usernames": ["bad user"]}}, "invalid name"),
        ({"ssh": {"threads": []}}, "threads"),
        ({"timeouts_minutes": {"port_scan": 0}}, "port_scan"),
        ({"estimated_durations_minutes": {"port_scan": 9999}}, "cannot fit"),
    ],
)
def test_invalid_config_values_are_rejected(write_config, raw, match):
    path = write_config(raw)
    with pytest.raises(ConfigError, match=match):
        load_config(path)


def test_unknown_keys_are_rejected(write_config):
    path = write_config({"ssh": {"valid_pasword": "typo"}})
    with pytest.raises(ConfigError, match="valid_pasword"):
        load_config(path)
    path = write_config({"shell": "bash"})
    with pytest.raises(ConfigError, match="shell"):
        load_config(path)


def test_valid_username_password_and_base_path(tmp_path, write_config):
    path = tmp_path / "cfg.json"
    path.write_text(
        json.dumps(
            {
                "dvwa": {
                    "base_path": "/DVWA/",
                    "username": "admin",
                    "password": "password",
                },
                "ssh": {
                    "usernames": ["testuser", "admin_2", "svc-user.1"],
                    "valid_password": "s3cret-test",
                },
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.dvwa.base_path == "/DVWA"
    assert cfg.ssh.usernames == ("testuser", "admin_2", "svc-user.1")
    assert cfg.ssh.valid_password == "s3cret-test"


def test_legacy_gobuster_wordlist_joins_the_default_wordlists(write_config):
    # Lab configs copied from the old example name only dirb/common.txt.
    legacy = write_config(
        {"web": {"gobuster_wordlist": "/usr/share/wordlists/dirb/common.txt"}}
    )
    assert [str(path) for path in load_config(legacy).web.wordlists] == list(
        KALI_WEB_WORDLISTS
    )

    custom = write_config({"web": {"gobuster_wordlist": "/opt/lists/mine.txt"}})
    assert [str(path) for path in load_config(custom).web.wordlists] == [
        *KALI_WEB_WORDLISTS,
        "/opt/lists/mine.txt",
    ]


@pytest.mark.parametrize("wordlists", [[], "/usr/share/wordlists/dirb/big.txt", [3]])
def test_web_wordlists_must_be_a_list_of_paths(write_config, wordlists):
    with pytest.raises(ConfigError, match="web.wordlists"):
        load_config(write_config({"web": {"wordlists": wordlists}}))
