import random
import re
from dataclasses import replace

import pytest

from attack_runner import (
    TARGET_IP,
    WEB_SCAN_TOOLS,
    CommandError,
    build_command_plan,
    validate_environment,
)

WORDLIST_TOOLS = ("gobuster", "ffuf", "dirb")
EXTENSION_FLAG = {"gobuster": "-x", "ffuf": "-e", "dirb": "-X"}
SLOW_MIN_SECONDS = 5 * 60


def only(*tools):
    return lambda tool: f"/usr/bin/{tool}" if tool in tools else None


def plan(cfg, tmp_path, *, seed=0, pace="fast", which=None, dry_run=False):
    return build_command_plan(
        "web_scan",
        cfg,
        random.Random(seed),
        tmp_path / f"web-{pace}-{seed}",
        pace=pace,
        which=which or only(*WEB_SCAN_TOOLS),
        dry_run=dry_run,
    )


def value(argv, name):
    return argv[argv.index(name) + 1]


def paths(result):
    (content,) = result.files.values()
    return content.splitlines()


def requests(result):
    """HTTP requests the scan sends: each path, times its extensions."""
    tool = result.argv[0]
    flag = EXTENSION_FLAG[tool]
    extensions = len(value(result.argv, flag).split(",")) if flag in result.argv else 0
    per_path = max(1, extensions) if tool == "dirb" else 1 + extensions
    return len(paths(result)) * per_path


def test_sessions_vary_tool_wordlist_paths_extensions_and_user_agent(cfg, tmp_path):
    second = tmp_path / "big.txt"
    second.write_text("\n".join(f"dir{i}" for i in range(4000)) + "\n", encoding="utf-8")
    cfg = replace(cfg, web=replace(cfg.web, wordlists=(*cfg.web.wordlists, second)))
    results = [plan(cfg, tmp_path, seed=seed) for seed in range(60)]
    assert {result.argv[0] for result in results} == set(WEB_SCAN_TOOLS)
    scans = [result for result in results if result.argv[0] != "nikto"]
    assert {result.extra["wordlist"] for result in scans} == {
        str(path) for path in cfg.web.wordlists
    }
    assert len({tuple(paths(result)) for result in scans}) == len(scans)
    assert any(EXTENSION_FLAG[r.argv[0]] in r.argv for r in scans)
    assert any(EXTENSION_FLAG[r.argv[0]] not in r.argv for r in scans)
    joined = [" ".join(result.argv) for result in results]
    assert any("Mozilla/5.0" in text for text in joined)
    assert any("Mozilla/5.0" not in text for text in joined)


def test_nikto_is_the_rarest_pick(cfg, tmp_path):
    tools = [
        plan(cfg, tmp_path, seed=seed, dry_run=True).argv[0] for seed in range(900)
    ]
    assert tools.count("nikto") < min(tools.count(tool) for tool in WORDLIST_TOOLS)


@pytest.mark.parametrize("seed", range(40))
def test_fast_scan_samples_500_to_3000_paths_into_the_session_folder(
    cfg, tmp_path, seed
):
    result = plan(cfg, tmp_path, seed=seed, which=only(*WORDLIST_TOOLS))
    (words_file,) = result.files
    assert words_file == tmp_path / f"web-fast-{seed}" / "web_scan_paths.txt"
    assert str(words_file) in result.argv
    sampled = paths(result)
    assert 500 <= len(sampled) <= 3000
    assert len(set(sampled)) == len(sampled)
    assert set(sampled) <= {f"path{i}" for i in range(5000)}


@pytest.mark.parametrize("tool", WEB_SCAN_TOOLS)
def test_every_tool_runs_unattended_and_only_against_the_target(cfg, tmp_path, tool):
    for seed in range(30):
        for pace in ("fast", "slow"):
            argv = plan(cfg, tmp_path, seed=seed, pace=pace, which=only(tool)).argv
            assert argv[0] == tool
            text = " ".join(argv)
            hosts = re.findall(r"https?://([^/\s]+)", text)
            assert hosts and set(hosts) == {TARGET_IP}
            assert set(re.findall(r"192\.168\.\d+\.\d+", text)) == {TARGET_IP}
            unattended = {
                "gobuster": ["-q"],
                "ffuf": ["-s", "-noninteractive"],
                "dirb": ["-S", "-r"],
                "nikto": ["-nointeractive"],
            }[tool]
            assert all(flag in argv for flag in unattended)


@pytest.mark.parametrize("tool", WORDLIST_TOOLS)
def test_slow_scan_is_one_paced_thread_lasting_5_minutes_within_the_timeout(
    cfg, tmp_path, tool
):
    for seed in range(30):
        result = plan(cfg, tmp_path, seed=seed, pace="slow", which=only(tool))
        argv = result.argv
        delay = {
            "gobuster": lambda: int(value(argv, "--delay").removesuffix("ms")) / 1000,
            "ffuf": lambda: float(value(argv, "-p")),
            "dirb": lambda: int(value(argv, "-z")) / 1000,
        }[tool]()
        if tool != "dirb":
            assert value(argv, "-t") == "1"
        seconds = requests(result) * delay
        assert SLOW_MIN_SECONDS * 0.98 <= seconds <= 8 * 60 * 1.02
        assert seconds < cfg.timeouts_seconds["web_scan"]


def test_slow_scan_of_a_short_wordlist_spreads_requests_out(cfg, tmp_path):
    short = tmp_path / "small.txt"
    short.write_text("\n".join(f"p{i}" for i in range(959)) + "\n", encoding="utf-8")
    cfg = replace(cfg, web=replace(cfg.web, wordlists=(short,)))
    for seed in range(20):
        result = plan(cfg, tmp_path, seed=seed, pace="slow", which=only("gobuster"))
        delay = int(value(result.argv, "--delay").removesuffix("ms")) / 1000
        assert delay <= 1
        assert requests(result) * delay >= SLOW_MIN_SECONDS * 0.98


def test_nikto_always_ends_before_the_timeout(cfg, tmp_path):
    for seed in range(30):
        for pace in ("fast", "slow"):
            argv = plan(cfg, tmp_path, seed=seed, pace=pace, which=only("nikto")).argv
            maxtime = int(value(argv, "-maxtime").removesuffix("s"))
            assert maxtime < cfg.timeouts_seconds["web_scan"]
            assert ("-Pause" in argv) == (pace == "slow")


def test_fast_scans_stay_small_enough_for_single_threaded_dirb(cfg, tmp_path):
    # dirb has one thread and no delay: 9,000 requests take a few minutes even at
    # 50 ms a response, well inside the 15-minute timeout.
    for seed in range(60):
        result = plan(cfg, tmp_path, seed=seed, which=only("dirb"))
        assert "-z" not in result.argv
        assert requests(result) <= 9000


def test_missing_wordlists_are_skipped(cfg, tmp_path):
    missing = tmp_path / "missing.txt"
    cfg = replace(cfg, web=replace(cfg.web, wordlists=(missing, *cfg.web.wordlists)))
    for seed in range(20):
        result = plan(cfg, tmp_path, seed=seed, which=only(*WORDLIST_TOOLS))
        assert result.extra["wordlist"] != str(missing)
    assert validate_environment(cfg, which=lambda tool: f"/usr/bin/{tool}") == []


def test_no_wordlist_fails_wordlist_tools_but_not_nikto(cfg, tmp_path):
    missing = (tmp_path / "a.txt", tmp_path / "b.txt")
    cfg = replace(cfg, web=replace(cfg.web, wordlists=missing))
    no_nikto = lambda tool: None if tool == "nikto" else f"/usr/bin/{tool}"  # noqa: E731
    problems = validate_environment(cfg, which=no_nikto)
    assert problems == [f"no web wordlist found (web.wordlists): {missing[0]}, {missing[1]}"]
    with pytest.raises(CommandError, match="no web wordlist found"):
        plan(cfg, tmp_path, which=no_nikto)
    for seed in range(10):
        assert plan(cfg, tmp_path, seed=seed).argv[0] == "nikto"


def test_comment_lines_are_not_paths(cfg, tmp_path):
    listing = tmp_path / "directory-list.txt"
    listing.write_text(
        "# Copyright 2007 James Fisher\n#\n" + "\n".join(f"d{i}" for i in range(800)),
        encoding="utf-8",
    )
    cfg = replace(cfg, web=replace(cfg.web, wordlists=(listing,)))
    result = plan(cfg, tmp_path, which=only("gobuster"))
    assert not any(word.startswith("#") for word in paths(result))


def test_dry_run_plans_without_tools_or_files(cfg, tmp_path):
    cfg = replace(cfg, web=replace(cfg.web, wordlists=(tmp_path / "missing.txt",)))
    for seed in range(10):
        result = plan(cfg, tmp_path, seed=seed, which=lambda tool: None, dry_run=True)
        assert result.argv[0] in WEB_SCAN_TOOLS
        assert result.files == {}
        assert not (tmp_path / f"web-fast-{seed}").exists()
