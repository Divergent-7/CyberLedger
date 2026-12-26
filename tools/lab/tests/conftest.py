import json
import sys
from pathlib import Path

import pytest

LAB_DIR = Path(__file__).resolve().parents[1]
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import attack_runner  # noqa: E402


@pytest.fixture
def wordlist(tmp_path: Path) -> Path:
    path = tmp_path / "rockyou.txt"
    path.write_text(
        "\n".join(f"password{i}" for i in range(1, 501)) + "\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def web_wordlist(tmp_path: Path) -> Path:
    path = tmp_path / "common.txt"
    path.write_text(
        "\n".join(f"path{i}" for i in range(5000)) + "\n", encoding="utf-8"
    )
    return path


@pytest.fixture
def write_config(tmp_path: Path):
    def _write(raw: dict) -> Path:
        path = tmp_path / "config.json"
        path.write_text(json.dumps(raw), encoding="utf-8")
        return path

    return _write


@pytest.fixture
def config_path(tmp_path: Path, wordlist: Path, web_wordlist: Path, write_config):
    return write_config(
        {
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
                "wordlists": [str(web_wordlist)],
                "threads": [5, 10],
            },
            "output": {
                "notes_csv": str(tmp_path / "notes.csv"),
                "jsonl_log": str(tmp_path / "sessions.jsonl"),
                "state_file": str(tmp_path / "state.json"),
                "session_log_dir": str(tmp_path / "session_logs"),
            },
        }
    )


@pytest.fixture
def cfg(config_path: Path):
    return attack_runner.load_config(config_path)
