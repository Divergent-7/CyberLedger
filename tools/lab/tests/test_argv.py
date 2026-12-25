import random
from dataclasses import replace
from pathlib import Path

import pytest

from attack_runner import (
    TARGET_IP,
    CommandError,
    build_brute_force_plan,
    build_command_plan,
    build_port_scan_argv,
    build_slow_brute_force_plan,
    build_sql_injection_argv,
    build_web_scan_argv,
    parse_hydra_success,
    sample_wordlist,
    validate_environment,
)


def test_port_scan_argv_varies_type_and_speed():
    rng = random.Random(123)
    scan_types = set()
    timings = set()
    for _ in range(80):
        argv = build_port_scan_argv(rng)
        assert argv[0] == "nmap"
        assert argv[-1] == TARGET_IP
        assert argv.count(TARGET_IP) == 1
        assert all(isinstance(part, str) for part in argv)
        scan_type = [part for part in argv if part in ("-sS", "-sT", "-sV")]
        assert len(scan_type) == 1
        scan_types.add(scan_type[0])
        timing = [part for part in argv if part.startswith("-T")]
        assert len(timing) == 1 and timing[0] in ("-T2", "-T3", "-T4")
        timings.add(timing[0])
    assert scan_types == {"-sS", "-sT", "-sV"}
    assert len(timings) > 1


def test_brute_force_argv_and_valid_password_appended_last(cfg, tmp_path):
    included_seen = False
    excluded_seen = False
    for seed in range(40):
        rng = random.Random(seed)
        work_dir = tmp_path / f"run-{seed}"
        plan = build_brute_force_plan(cfg, rng, work_dir)
        argv = plan.argv
        assert plan.label == "brute_force"
        assert argv[0] == "hydra"
        assert argv[-1] == f"ssh://{TARGET_IP}"
        assert "-f" in argv
        usernames = plan.extra["usernames"]
        assert set(usernames) <= set(cfg.ssh.usernames)
        assert "-t" in argv
        assert int(argv[argv.index("-t") + 1]) in cfg.ssh.threads
        password_file = work_dir / "brute_force_passwords.txt"
        assert argv[argv.index("-P") + 1] == str(password_file)
        lines = plan.files[password_file].splitlines()
        assert lines
        assert len(lines) * len(usernames) <= cfg.ssh.brute_password_max + 2 * len(usernames)
        if plan.extra["include_valid_password"]:
            included_seen = True
            assert lines[-1] == "validpass"
            assert lines.count("validpass") == 1
        else:
            excluded_seen = True
            assert "validpass" not in lines
    assert included_seen and excluded_seen


def test_brute_force_sometimes_tries_several_usernames(cfg, tmp_path):
    counts = set()
    for seed in range(40):
        work_dir = tmp_path / f"run-{seed}"
        plan = build_brute_force_plan(cfg, random.Random(seed), work_dir)
        argv, usernames = plan.argv, plan.extra["usernames"]
        counts.add(len(usernames))
        assert len(set(usernames)) == len(usernames)
        if len(usernames) == 1:
            assert argv[argv.index("-l") + 1] == usernames[0]
            assert "-L" not in argv
        else:
            username_file = work_dir / "brute_force_usernames.txt"
            assert argv[argv.index("-L") + 1] == str(username_file)
            assert "-l" not in argv
            assert plan.files[username_file].splitlines() == usernames
    assert 1 in counts and max(counts) > 1


def test_brute_force_without_valid_password_never_appends_one(cfg, tmp_path):
    cfg_no_valid = replace(cfg, ssh=replace(cfg.ssh, valid_password=None))
    for seed in range(10):
        plan = build_brute_force_plan(
            cfg_no_valid, random.Random(seed), tmp_path / f"run-{seed}"
        )
        assert plan.extra["include_valid_password"] is False
        password_file = next(iter(plan.files))
        assert len(plan.files[password_file].splitlines()) >= 1


def test_slow_brute_force_is_one_attempt_per_minute(cfg, tmp_path):
    work_dir = tmp_path / "slow"
    plan = build_slow_brute_force_plan(cfg, random.Random(7), work_dir)
    argv = plan.argv
    assert plan.label == "slow_brute_force"
    assert argv[0] == "hydra"
    assert argv[argv.index("-t") + 1] == "1"
    assert argv[argv.index("-W") + 1] == "60"
    assert "-f" not in argv
    assert argv[-1] == f"ssh://{TARGET_IP}"
    password_file = work_dir / "slow_brute_force_passwords.txt"
    lines = plan.files[password_file].splitlines()
    assert len(lines) == cfg.ssh.slow_password_count
    assert "validpass" not in lines


def test_sql_injection_argv_uses_dvwa_url_and_cookie(cfg, tmp_path):
    work_dir = tmp_path / "sqli"
    argv = build_sql_injection_argv(
        cfg, random.Random(4), "PHPSESSID=deadbeef", work_dir
    )
    assert argv[0] == "sqlmap"
    assert argv[argv.index("-u") + 1] == (
        "http://192.168.56.102/DVWA/vulnerabilities/sqli/"
        "?id=1&Submit=Submit"
    )
    assert "--batch" in argv
    assert any("PHPSESSID=deadbeef" in part for part in argv)
    assert "--flush-session" in argv
    assert f"--output-dir={work_dir / 'sqlmap'}" in argv
    assert all(isinstance(part, str) for part in argv)

    combinations = set()
    for seed in range(40):
        parts = build_sql_injection_argv(
            cfg, random.Random(seed), "PHPSESSID=x", tmp_path / "sqli"
        )
        combos = tuple(
            next(p for p in parts if p.startswith(flag))
            for flag in ("--level=", "--risk=", "--threads=")
        )
        combinations.add(combos)
    assert len(combinations) > 1


def test_web_scan_prefers_gobuster_and_falls_back_to_nikto(cfg):
    gobuster_argv = build_web_scan_argv(
        cfg, random.Random(1), which=lambda tool: f"/usr/bin/{tool}"
    )
    assert gobuster_argv[0] == "gobuster"
    assert gobuster_argv[gobuster_argv.index("-u") + 1] == (
        "http://192.168.56.102/"
    )
    assert gobuster_argv[gobuster_argv.index("-w") + 1] == str(
        cfg.web.gobuster_wordlist
    )
    threads = int(gobuster_argv[gobuster_argv.index("-t") + 1])
    assert threads in cfg.web.threads
    assert all("192.168.56.102" in part for part in gobuster_argv if "http" in part)

    nikto_argv = build_web_scan_argv(
        cfg,
        random.Random(1),
        which=lambda tool: "/usr/bin/nikto" if tool == "nikto" else None,
    )
    assert nikto_argv[0] == "nikto"
    assert nikto_argv[nikto_argv.index("-h") + 1] == "http://192.168.56.102/"

    with pytest.raises(CommandError, match="gobuster or nikto"):
        build_web_scan_argv(cfg, random.Random(1), which=lambda tool: None)

    dry_argv = build_web_scan_argv(
        cfg, random.Random(1), which=lambda tool: None, dry_run=True
    )
    assert dry_argv[0] == "gobuster"


def test_web_scan_varies_threads(cfg):
    threads = set()
    for seed in range(20):
        argv = build_web_scan_argv(
            cfg,
            random.Random(seed),
            which=lambda tool: "/usr/bin/gobuster",
        )
        threads.add(argv[argv.index("-t") + 1])
    assert len(threads) > 1


def test_build_command_plan_covers_every_label(cfg, tmp_path):
    rng = random.Random(3)
    for label in ("port_scan", "brute_force", "slow_brute_force", "web_scan"):
        plan = build_command_plan(
            label,
            cfg,
            rng,
            tmp_path / label,
            which=lambda tool: f"/usr/bin/{tool}",
        )
        assert plan.label == label
        assert isinstance(plan.argv, list) and plan.argv
    sql_plan = build_command_plan(
        "sql_injection",
        cfg,
        rng,
        tmp_path / "sql",
        dvwa_cookie="PHPSESSID=abc",
    )
    assert sql_plan.argv[0] == "sqlmap"
    with pytest.raises(CommandError, match="unknown attack label"):
        build_command_plan("rm_rf", cfg, rng, tmp_path / "x")


def test_validate_environment_reports_missing_tools_and_wordlists(cfg, tmp_path):
    problems = validate_environment(cfg, which=lambda tool: None)
    joined = "\n".join(problems)
    assert "nmap" in joined and "hydra" in joined and "sqlmap" in joined
    assert "gobuster or nikto" in joined

    cfg_missing = replace(
        cfg,
        ssh=replace(cfg.ssh, wordlist=tmp_path / "missing-rockyou.txt"),
        web=replace(
            cfg.web,
            gobuster_wordlist=tmp_path / "missing-common.txt",
        ),
    )
    problems = validate_environment(
        cfg_missing, which=lambda tool: f"/usr/bin/{tool}"
    )
    joined = "\n".join(problems)
    assert str(tmp_path / "missing-rockyou.txt") in joined
    assert str(tmp_path / "missing-common.txt") in joined


def test_validate_environment_passes_with_tools_and_wordlists(cfg):
    problems = validate_environment(
        cfg, which=lambda tool: f"/usr/bin/{tool}"
    )
    assert problems == []


def test_nikto_does_not_require_gobuster_wordlist(cfg, tmp_path):
    cfg_missing = replace(
        cfg,
        web=replace(
            cfg.web,
            gobuster_wordlist=tmp_path / "missing-common.txt",
        ),
    )
    problems = validate_environment(
        cfg_missing,
        which=lambda tool: "/usr/bin/nikto" if tool == "nikto" else (
            None if tool == "gobuster" else f"/usr/bin/{tool}"
        ),
    )
    assert problems == []


def test_sample_wordlist_respects_count_and_errors(cfg, tmp_path):
    rng = random.Random(1)
    words = sample_wordlist(cfg.ssh.wordlist, 7, rng)
    assert len(words) == 7
    assert len(set(words)) == 7
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n", encoding="utf-8")
    with pytest.raises(CommandError, match="empty"):
        sample_wordlist(empty, 3, rng)
    with pytest.raises(CommandError, match="cannot read"):
        sample_wordlist(tmp_path / "nope.txt", 3, rng)


def test_parse_hydra_success():
    output = (
        "[DATA] attacking ssh://192.168.56.102:22/\n"
        "[22][ssh] host: 192.168.56.102   login: testuser   "
        "password: validpass\n"
        "1 of 1 target successfully completed, 1 valid password found\n"
    )
    assert parse_hydra_success(output) == ("testuser", "validpass")
    assert parse_hydra_success("no success here") is None


def test_port_scan_never_uses_syn_scan_without_root():
    """nmap -sS needs root; without it the runner must pick -sT or -sV instead."""
    import random as _random

    for seed in range(200):
        argv = build_port_scan_argv(_random.Random(seed), can_syn_scan=False)
        assert "-sS" not in argv
        assert ("-sT" in argv) or ("-sV" in argv)
