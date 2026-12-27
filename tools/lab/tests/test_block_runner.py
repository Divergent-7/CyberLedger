import csv
import json
import random
import subprocess
import threading
import time
from collections import Counter, defaultdict
from dataclasses import replace

import pytest

import attack_runner
from attack_runner import (
    LABELS,
    LANE_WIDTHS,
    BlockRunner,
    PlannedSession,
    WEB_SCAN_TOOLS,
    SafetyReport,
    UserHabits,
)

ROOT_REPORT = SafetyReport(
    interface="eth1",
    attacker_ip="192.168.56.101",
    route_output="192.168.56.102 dev eth1 src 192.168.56.101",
    reached_by="TCP 22",
)
TOOLS = {"nmap", "hydra", "sqlmap", *WEB_SCAN_TOOLS}


class FakeLab:
    """Answers the ip commands the runner sends, like a kernel with namespaces."""

    def __init__(
        self, *, namespaces=(), root_links=(), src=None, default_route="", ping_fails=False
    ):
        self.namespaces = {name: None for name in namespaces}
        self.root_links = {"lo", "eth1", *root_links}
        self.src = src
        self.default_route = default_route
        self.ping_fails = ping_fails
        self.added = []
        self.deleted = []
        self.calls = []
        self.lock = threading.Lock()

    def __call__(self, argv):
        argv = list(argv)
        with self.lock:
            self.calls.append(argv)
            return self.answer(argv) or ""

    def answer(self, argv):
        match argv:
            case ["ip", "netns", "list"]:
                return "".join(f"{name} (id: {i})\n" for i, name in enumerate(self.namespaces))
            case ["ip", "-o", "link", "show"]:
                return "".join(
                    f"{i}: {name}@eth1: <UP> mtu 1500\n" if name.startswith("clv")
                    else f"{i}: {name}: <UP> mtu 1500\n"
                    for i, name in enumerate(sorted(self.root_links), 1)
                )
            case ["ip", "netns", "add", netns]:
                assert netns not in self.namespaces
                self.namespaces[netns] = None
                self.added.append(netns)
            case ["ip", "link", "add", "link", "eth1", "name", link, "type", "ipvlan", "mode", "l2"]:
                assert link not in self.root_links
                self.root_links.add(link)
            case ["ip", "link", "set", link, "netns", netns]:
                self.root_links.remove(link)
            case ["ip", "-n", netns, "addr", "add", cidr, "dev", _]:
                self.namespaces[netns] = cidr.removesuffix("/24")
            case ["ip", "-n", _, "link", "set", _, "up"]:
                pass
            case ["ip", "netns", "del", netns]:
                del self.namespaces[netns]
                self.deleted.append(netns)
            case ["ip", "link", "del", link]:
                self.root_links.remove(link)
            case ["ip", "netns", "exec", netns, *inner]:
                return self.inside(netns, inner)
            case _:
                raise AssertionError(f"unexpected ip command: {argv}")

    def inside(self, netns, inner):
        address = self.namespaces[netns]
        link = "clv" + netns.removeprefix("cl-")
        match inner:
            case ["ip", "-o", "-4", "addr", "show"]:
                return (
                    "1: lo    inet 127.0.0.1/8 scope host lo\n"
                    f"2: {link}@if2    inet {address}/24 scope global {link}\n"
                )
            case ["ip", "route", "get", "192.168.56.102"]:
                return f"192.168.56.102 dev {link} src {self.src or address} uid 0\n"
            case ["ip", "-4", "route", "show", "default"]:
                return self.default_route
            case ["ping", "-c", "1", "-W", "3", "192.168.56.102"]:
                if self.ping_fails:
                    raise attack_runner.SafetyError("ping: 100% packet loss")
                return ""
        raise AssertionError(f"unexpected command in {netns}: {inner}")


class FakeProc:
    def __init__(self, tools, label, seconds):
        self.tools = tools
        self.label = label
        self.started = time.monotonic()
        self.ends = self.started + seconds
        self.returncode = None

    def _finish(self, code):
        if self.returncode is None:
            self.returncode = code
            self.tools.finished(self)

    def poll(self):
        if self.returncode is None and time.monotonic() >= self.ends:
            self._finish(0)
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            left = self.ends - time.monotonic()
            if timeout is not None and left > timeout:
                time.sleep(timeout)
                raise subprocess.TimeoutExpired("fake", timeout)
            time.sleep(max(left, 0))
            self._finish(0)
        return self.returncode

    def terminate(self):
        self._finish(-15)

    def kill(self):
        self._finish(-9)


class FakeTools:
    """popen stand-in: attack tools run `seconds`, curl and ssh return at once."""

    def __init__(self, lab, labels, *, seconds=0.05, on_tool=None):
        self.lab = lab
        self.labels = labels  # address -> planned label
        self.seconds = seconds
        self.on_tool = on_tool
        self.argvs = []
        self.live = Counter()
        self.peak = Counter()
        self.runs = defaultdict(list)  # label -> [(started, ended)]
        self.lock = threading.Lock()

    def __call__(self, argv, **kwargs):
        argv = list(argv)
        assert kwargs["shell"] is False
        assert argv[:3] == ["ip", "netns", "exec"]
        with self.lock:
            self.argvs.append(argv)
        if argv[4] not in TOOLS:
            return FakeProc(self, None, 0)
        label = self.labels[self.lab.namespaces[argv[3]]]
        with self.lock:
            self.live[label] += 1
            self.peak[label] = max(self.peak[label], self.live[label])
        proc = FakeProc(self, label, self.seconds)
        if self.on_tool:
            self.on_tool(argv)
        return proc

    def finished(self, proc):
        if proc.label is None:
            return
        with self.lock:
            self.live[proc.label] -= 1
            self.runs[proc.label].append((proc.started, time.monotonic()))

    def tool_argvs(self):
        return [argv for argv in self.argvs if argv[4] in TOOLS]


def habits(**over):
    values = dict(
        think_seconds=0.05,
        page_pool=("/DVWA/", "/DVWA/login.php"),
        miss_rate=0.0,
        ssh_admin=False,
        typo_rate=0.0,
        wrong_names=1,
        tries_https=False,
        stay_seconds=None,
    )
    values.update(over)
    return UserHabits(**values)


def attack(label, octet, *, browse=0):
    return PlannedSession(
        label=label,
        pace="fast",
        address=f"192.168.56.{octet}",
        browse_seconds=browse,
        habits=habits() if browse else None,
    )


def user(octet, **over):
    return PlannedSession("normal", "slow", f"192.168.56.{octet}", 0, habits(**over))


@pytest.fixture
def block_cfg(cfg, monkeypatch):
    monkeypatch.setattr(attack_runner, "dvwa_login", lambda dvwa: "PHPSESSID=fake")
    return replace(
        cfg,
        block=replace(
            cfg.block,
            gap_seconds=(0, 0),
            port_scan_pause_seconds=0,
            browse_seconds=(1, 1),
            tail_seconds=0,
        ),
    )


def run_block(cfg, sessions, *, lab=None, seconds=0.05, on_tool=None, stop=None):
    lab = lab or FakeLab()
    tools = FakeTools(
        lab, {s.address: s.label for s in sessions}, seconds=seconds, on_tool=on_tool
    )
    logs = []
    runner = BlockRunner(
        cfg,
        attack_runner._empty_state(),
        random.Random(3),
        ip_runner=lab,
        popen=tools,
        stop_event=stop,
        safety_checker=lambda: ROOT_REPORT,
        which=lambda tool: f"/usr/bin/{tool}",
        log=logs.append,
    )
    code = runner.run_block(sessions)
    return code, lab, tools, logs


def notes_rows(cfg):
    if not cfg.output.notes_csv.exists():
        return []
    with cfg.output.notes_csv.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def jsonl_records(cfg):
    lines = cfg.output.jsonl_log.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def test_lanes_never_run_more_tools_of_a_label_than_its_width(block_cfg):
    sessions = [attack(label, 120 + 10 * i + n) for i, label in enumerate(LABELS) for n in range(5)]
    code, _, tools, _ = run_block(block_cfg, sessions, seconds=0.3)
    assert code == 0
    assert all(tools.peak[label] <= width for label, width in LANE_WIDTHS.items())
    # Lanes run side by side. A loaded machine may not fill all four at the same moment.
    assert tools.peak["slow_brute_force"] >= 2
    assert {label: len(runs) for label, runs in tools.runs.items()} == {label: 5 for label in LABELS}


def test_the_port_scan_pause_holds_the_slot_before_the_next_scan(block_cfg):
    cfg = replace(block_cfg, block=replace(block_cfg.block, port_scan_pause_seconds=0.6))
    code, _, tools, _ = run_block(cfg, [attack("port_scan", 120), attack("port_scan", 121)])
    assert code == 0
    (_, first_end), (second_start, _) = sorted(tools.runs["port_scan"])
    assert second_start - first_end >= 0.6


def test_browsing_holds_no_slot_so_the_next_attack_waits_only_for_the_tool(block_cfg):
    # Two brute_force sessions share one lane and each browses 3 s first. The second
    # browses while the first browses and attacks, so its attack follows the first
    # one's 0.05 s tool run, not another 3 s of browsing.
    sessions = [attack("brute_force", 150, browse=3), attack("brute_force", 151, browse=3)]
    code, _, tools, _ = run_block(block_cfg, sessions)
    assert code == 0
    (first_start, _), (second_start, _) = sorted(tools.runs["brute_force"])
    assert second_start - first_start < 2.5


def test_rows_use_planned_addresses_and_browsing_ends_at_the_attack(block_cfg):
    sessions = [
        attack("port_scan", 130, browse=1),
        attack("web_scan", 131),
        user(140),
        user(141, ssh_admin=True, tries_https=True),
    ]
    code, _, tools, _ = run_block(block_cfg, sessions)
    assert code == 0

    rows = notes_rows(block_cfg)
    by_address = defaultdict(list)
    for row in rows:
        by_address[row["from_ip"]].append(row["label"])
    assert by_address == {
        "192.168.56.130": ["normal", "port_scan"],
        "192.168.56.131": ["web_scan"],
        "192.168.56.140": ["normal"],
        "192.168.56.141": ["normal"],
    }
    attack_rows = [row for row in rows if row["label"] != "normal"]
    tools_by_address = {
        row["from_ip"]: row["tool_and_command"].split()[0] for row in attack_rows
    }
    assert tools_by_address["192.168.56.130"] == "nmap"
    assert tools_by_address["192.168.56.131"] in WEB_SCAN_TOOLS

    records = {(r["from_ip"], r["label"]): r for r in jsonl_records(block_cfg)}
    browse = records[("192.168.56.130", "normal")]
    scan = records[("192.168.56.130", "port_scan")]
    assert browse["end_epoch"] == scan["start_epoch"]
    assert browse["duration_seconds"] >= 1
    assert browse["notes"].startswith("browsing before port_scan; requests ")
    browse_clicks = [
        a for a in tools.argvs if a[3] == "cl-130" and a[4] == "curl"
    ]
    assert browse_clicks and all(a[-1].startswith("http://192.168.56.102/DVWA/") for a in browse_clicks)


def test_each_session_gets_its_namespace_and_the_attack_runs_inside_it(block_cfg):
    lab = FakeLab(namespaces=["cl-200", "docker-1"], root_links=["clv201"])
    sessions = [attack("port_scan", 130), attack("sql_injection", 131), user(140)]
    code, lab, tools, _ = run_block(block_cfg, sessions, lab=lab)
    assert code == 0

    assert lab.deleted[0] == "cl-200"
    assert sorted(lab.added) == ["cl-130", "cl-131", "cl-140"]
    assert sorted(lab.deleted) == ["cl-130", "cl-131", "cl-140", "cl-200"]
    assert list(lab.namespaces) == ["docker-1"]
    assert lab.root_links == {"lo", "eth1"}
    assert ["ip", "-n", "cl-130", "addr", "add", "192.168.56.130/24", "dev", "clv130"] in lab.calls

    scans = {argv[3]: argv[4:] for argv in tools.tool_argvs()}
    assert scans["cl-130"][0] == "nmap"
    assert scans["cl-131"][0] == "sqlmap"
    commands = {row["from_ip"]: row["tool_and_command"] for row in notes_rows(block_cfg)}
    assert commands["192.168.56.130"].startswith("nmap ")
    assert "netns" not in commands["192.168.56.131"]


def test_namespace_safety_runs_inside_the_namespace(block_cfg):
    code, lab, _, _ = run_block(block_cfg, [attack("port_scan", 130)])
    assert code == 0
    inside = [argv[4:] for argv in lab.calls if argv[:4] == ["ip", "netns", "exec", "cl-130"]]
    assert ["ip", "route", "get", "192.168.56.102"] in inside
    assert ["ip", "-4", "route", "show", "default"] in inside
    assert ["ping", "-c", "1", "-W", "3", "192.168.56.102"] in inside


def test_namespace_safety_opens_no_connection_the_victim_logs(block_cfg):
    code, lab, _, _ = run_block(block_cfg, [user(140)])
    assert code == 0
    inside = [argv[4:] for argv in lab.calls if argv[:4] == ["ip", "netns", "exec", "cl-140"]]
    assert [a[0] for a in inside if a[0] not in ("ip", "ping")] == []


@pytest.mark.parametrize(
    "lab",
    [
        FakeLab(src="192.168.56.199"),
        FakeLab(default_route="default via 10.0.2.2 dev eth0\n"),
        FakeLab(ping_fails=True),
    ],
    ids=["wrong source address", "default route", "victim does not answer"],
)
def test_an_unsafe_namespace_runs_nothing_and_writes_no_row(block_cfg, lab):
    code, lab, tools, logs = run_block(block_cfg, [attack("port_scan", 130), user(140)], lab=lab)
    assert code == 1
    assert tools.argvs == []
    assert notes_rows(block_cfg) == []
    assert sum("safety check failed, nothing was run" in line for line in logs) == 2
    assert lab.namespaces == {}


def test_a_stopped_block_ends_every_session_and_deletes_the_namespaces(block_cfg):
    stop = threading.Event()
    sessions = [attack("port_scan", 130), attack("port_scan", 131), user(140)]
    started = time.monotonic()
    code, lab, tools, _ = run_block(
        block_cfg, sessions, seconds=30, on_tool=lambda argv: stop.set(), stop=stop
    )
    assert time.monotonic() - started < 5
    assert code == 130
    rows = notes_rows(block_cfg)
    [scan] = [r for r in rows if r["label"] == "port_scan"]
    assert scan["from_ip"] in {"192.168.56.130", "192.168.56.131"}
    assert "stopped early" in scan["notes"]
    normal = [r for r in rows if r["label"] == "normal"]
    assert [r["from_ip"] for r in normal] == ["192.168.56.140"]
    assert "stopped early" in normal[0]["notes"]
    assert len(tools.tool_argvs()) == 1
    assert lab.namespaces == {}


def test_a_block_records_when_each_address_was_last_used(block_cfg):
    before = time.time()
    run_block(block_cfg, [attack("web_scan", 130), user(140)])
    state = json.loads(block_cfg.output.state_file.read_text(encoding="utf-8"))
    used = state[attack_runner.ADDRESS_STATE_KEY]
    assert set(used) == {"192.168.56.130", "192.168.56.140"}
    assert all(before <= epoch <= time.time() + 1 for epoch in used.values())
    assert state["version"] == 1
    assert state["sessions_recorded"] == 2
    assert attack_runner.load_state(block_cfg.output.state_file)[attack_runner.ADDRESS_STATE_KEY] == used


def test_an_admin_mistypes_then_logs_in_and_tries_https_from_its_namespace(
    block_cfg, monkeypatch
):
    monkeypatch.setattr(attack_runner, "ADMIN_VISIT_SHARE", 1.0)
    monkeypatch.setattr(attack_runner, "HTTPS_VISIT_SHARE", 1.0)
    monkeypatch.setattr(attack_runner, "WRONG_PASSWORD_GAP_SECONDS", (0, 0))
    admin = user(140, ssh_admin=True, typo_rate=1.0, wrong_names=2, tries_https=True)
    code, _, tools, _ = run_block(block_cfg, [attack("web_scan", 130), admin], seconds=0.5)
    assert code == 0

    in_user = [argv[4:] for argv in tools.argvs if argv[:4] == ["ip", "netns", "exec", "cl-140"]]
    https = [argv for argv in in_user if argv[-1] == "https://192.168.56.102/"]
    assert https and all(argv[:6] == ["curl", "-s", "-o", "/dev/null", "--max-time", "5"] for argv in https)
    logins = [(argv[2], argv[-2]) for argv in in_user if argv[0] == "sshpass"]
    *wrong, last = logins
    assert last == ("validpass", "testuser@192.168.56.102")
    assert 1 <= len(wrong) <= 5
    assert all(password != "validpass" for password, _ in wrong)
    assert {target for _, target in wrong} <= {"testuser@192.168.56.102", "ubuntu@192.168.56.102"}

    [row] = [r for r in notes_rows(block_cfg) if r["from_ip"] == "192.168.56.140"]
    assert f"wrong passwords {len(wrong)}" in row["notes"]
    assert "ssh logins 1" in row["notes"]
    assert f"https tries {len(https)}" in row["notes"]
