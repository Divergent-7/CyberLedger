"""normal-traffic.sh run for real, with fake network tools on PATH."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "normal-traffic.sh"
PERSONAS = {f"192.168.56.{n}" for n in range(111, 115)}


@pytest.fixture
def lab(tmp_path: Path):
    """Returns (env, calls file). The VM has the persona addresses, and DVWA and SSH answer."""
    calls = tmp_path / "calls.txt"
    calls.touch()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    real_sleep = shutil.which("sleep")
    fakes = {
        "ip": 'for a in $ADDRESSES; do echo "3: enp0s8    inet $a/24 scope global enp0s8"; done',
        "curl": 'echo "curl $*" >> "$CALLS"; [[ "$*" == *http_code* ]] && printf "$STATUS"; exit 0',
        "ssh": 'echo "ssh $*" >> "$CALLS"; exit "$SSH_EXIT"',
        "sshpass": 'echo "sshpass $*" >> "$CALLS"; exit 5',
        "sleep": f"exec {real_sleep} 0.01",
    }
    for name, body in fakes.items():
        path = bin_dir / name
        path.write_text(f"#!/usr/bin/env bash\n{body}\n")
        path.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "CALLS": str(calls),
        "ADDRESSES": " ".join(["192.168.56.103", *sorted(PERSONAS)]),
        "STATUS": "200",
        "SSH_EXIT": "0",
    }
    env.pop("BASE", None)
    return env, calls


def wait_for(condition, seconds: float = 15) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


def source_of(call: str) -> str:
    words = call.split()
    return words[words.index("-b" if "ssh" in words[0] else "--interface") + 1]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"ADDRESSES": "192.168.56.101 " + " ".join(sorted(PERSONAS))}, "attacker VM"),
        ({"ADDRESSES": "192.168.56.103 192.168.56.111"}, "no address 192.168.56.112"),
        ({"STATUS": "404"}, "Set BASE"),
        ({"SSH_EXIT": "255"}, "ssh-copy-id"),
    ],
)
def test_refuses_to_start_when_the_vm_is_not_ready(lab, change, message) -> None:
    env, _ = lab
    result = subprocess.run(
        ["bash", SCRIPT], env={**env, **change}, capture_output=True, text=True, timeout=20
    )
    assert result.returncode == 1
    assert message in result.stderr


def test_each_person_uses_their_own_address_and_only_the_victim(lab) -> None:
    env, calls = lab
    process = subprocess.Popen(["bash", SCRIPT], env=env, stdout=subprocess.PIPE, text=True)
    try:
        seen = lambda: calls.read_text().splitlines()  # noqa: E731
        assert wait_for(
            lambda: any(c.startswith("sshpass") for c in seen())
            and {source_of(c) for c in seen()} == PERSONAS
        )
    finally:
        process.send_signal(signal.SIGTERM)
        output, _ = process.communicate(timeout=20)

    for call in seen():
        assert "192.168.56.102" in call
        if "ssh" in call.split()[0]:
            assert source_of(call) == "192.168.56.112"
    assert "Started." in output and "Stopped." in output


def test_stop_ends_every_person(lab) -> None:
    env, calls = lab
    process = subprocess.Popen(["bash", SCRIPT], env=env, stdout=subprocess.DEVNULL)
    assert wait_for(lambda: len(calls.read_text().splitlines()) > 10)
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=20) == 0

    time.sleep(0.3)  # A command that was already running may still finish.
    after_stop = calls.read_text()
    time.sleep(0.5)
    assert calls.read_text() == after_stop


def test_an_empty_base_means_the_site_root(lab) -> None:
    env, calls = lab
    process = subprocess.Popen(["bash", SCRIPT], env={**env, "BASE": ""}, stdout=subprocess.DEVNULL)
    try:
        assert wait_for(lambda: "http://192.168.56.102/login.php" in calls.read_text())
        assert "/DVWA" not in calls.read_text()
    finally:
        process.terminate()
        process.wait(timeout=20)


def test_people_also_use_forms_and_https(lab) -> None:
    env, calls = lab
    process = subprocess.Popen(["bash", SCRIPT], env=env, stdout=subprocess.DEVNULL)
    try:
        assert wait_for(
            lambda: all(
                part in calls.read_text()
                for part in ("?id=", "?name=", "https://192.168.56.102/")
            )
        )
    finally:
        process.terminate()
        process.wait(timeout=20)
