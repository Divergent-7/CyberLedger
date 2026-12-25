import random
from collections import Counter
from dataclasses import replace

import pytest

import attack_runner
from attack_runner import (
    ADDRESS_REUSE_SECONDS,
    LABELS,
    PACED_LABELS,
    BlockConfig,
    ConfigError,
    available_addresses,
    load_config,
    plan_block,
)

NOW = 1_800_000_000.0


def plan(cfg, block="train", seed=1, free=None):
    pool = cfg.block.address_pool if free is None else free
    return plan_block(block, cfg, random.Random(seed), list(pool))


@pytest.mark.parametrize(
    ("block", "attacks", "users"), [("train", 12, 16), ("test", 8, 12)]
)
def test_a_block_has_its_configured_sessions_per_label(cfg, block, attacks, users):
    sessions = plan(cfg, block)
    counts = Counter(session.label for session in sessions)
    assert counts == {**{label: attacks for label in LABELS}, "normal": users}


def test_block_sizes_come_from_the_config(write_config):
    cfg = load_config(
        write_config({"block": {"test": {"attacks_per_label": 3, "normal_users": 2}}})
    )
    counts = Counter(session.label for session in plan(cfg, "test"))
    assert counts == {**{label: 3 for label in LABELS}, "normal": 2}


@pytest.mark.parametrize(("block", "fast"), [("train", 5), ("test", 3)])
def test_paced_labels_run_40_percent_fast(cfg, block, fast):
    sessions = plan(cfg, block)
    for label in LABELS:
        paces = Counter(s.pace for s in sessions if s.label == label)
        if label in PACED_LABELS:
            assert paces["fast"] == fast
        else:
            assert paces == {"slow": len([s for s in sessions if s.label == label])}


def test_half_the_attacks_browse_for_10_to_60_minutes_first(cfg):
    sessions = plan(cfg)
    for label in LABELS:
        attacks = [s for s in sessions if s.label == label]
        browsing = [s for s in attacks if s.browse_seconds]
        assert len(browsing) == len(attacks) // 2
        for session in browsing:
            assert 600 <= session.browse_seconds <= 3600
            assert session.habits is not None
            assert not session.habits.ssh_admin
            assert not session.habits.tries_https
        for session in attacks:
            if not session.browse_seconds:
                assert session.habits is None


def test_normal_user_habits_stay_in_their_ranges(cfg):
    users = [
        s
        for seed in range(30)
        for s in plan(cfg, seed=seed)
        if s.label == "normal"
    ]
    pages = set(attack_runner.page_universe("/DVWA"))
    assert len(pages) == 200
    for user in users:
        habits = user.habits
        assert user.browse_seconds == 0
        assert 1 <= habits.think_seconds <= 60
        assert 4 <= len(habits.page_pool) <= 200
        assert len(set(habits.page_pool)) == len(habits.page_pool)
        assert set(habits.page_pool) <= pages
        assert 0 <= habits.miss_rate <= 0.22
        assert 0 <= habits.typo_rate <= 0.6
        assert 1 <= habits.wrong_names <= 3
        assert habits.stay_seconds is None or 300 <= habits.stay_seconds <= 3600
    per_block = [
        [s.habits for s in plan(cfg, seed=seed) if s.label == "normal"]
        for seed in range(5)
    ]
    for habits in per_block:
        assert sum(h.ssh_admin for h in habits) == 6  # 40% of 16
        assert sum(h.tries_https for h in habits) == 5  # 30% of 16
        assert sum(h.stay_seconds is None for h in habits) == 5


def test_page_pools_follow_the_dvwa_base_path(write_config):
    cfg = load_config(write_config({"dvwa": {"base_path": "/"}}))
    paths = {p for s in plan(cfg) if s.habits for p in s.habits.page_pool}
    assert all(path.startswith("/") and not path.startswith("/DVWA") for path in paths)
    assert "/vulnerabilities/sqli/?id=1&Submit=Submit" in attack_runner.page_universe("")


def test_every_session_gets_its_own_free_address(cfg):
    sessions = plan(cfg)
    addresses = [s.address for s in sessions]
    assert len(set(addresses)) == len(addresses) == 76
    assert set(addresses) <= set(cfg.block.address_pool)
    assert not {"192.168.56.101", "192.168.56.102"} & set(addresses)


def test_allocation_prefers_never_used_addresses():
    pool = ["192.168.56.120", "192.168.56.121", "192.168.56.122", "192.168.56.123"]
    last_end = {
        "192.168.56.120": NOW - ADDRESS_REUSE_SECONDS - 10,
        "192.168.56.121": NOW - ADDRESS_REUSE_SECONDS - 500,
    }
    assert available_addresses(pool, last_end, NOW) == [
        "192.168.56.122",
        "192.168.56.123",
        "192.168.56.121",
        "192.168.56.120",
    ]


def test_an_address_is_reused_only_24_hours_after_its_last_session():
    pool = ["192.168.56.120", "192.168.56.121"]
    last_end = {
        "192.168.56.120": NOW - ADDRESS_REUSE_SECONDS,
        "192.168.56.121": NOW - ADDRESS_REUSE_SECONDS + 1,
    }
    assert available_addresses(pool, last_end, NOW) == ["192.168.56.120"]


def test_a_block_uses_never_used_addresses_before_rested_ones(cfg):
    pool = cfg.block.address_pool
    rested = {address: NOW - 2 * ADDRESS_REUSE_SECONDS for address in pool[:100]}
    sessions = plan(cfg, "test", free=available_addresses(pool, rested, NOW))
    used = {s.address for s in sessions}
    assert set(pool[100:]) <= used  # all 40 never-used addresses come first


def test_a_pool_too_small_for_the_block_fails_with_the_missing_count(cfg):
    free = cfg.block.address_pool[:70]
    with pytest.raises(ConfigError, match=r"needs 76 addresses but only 70 .* 6 missing"):
        plan(cfg, "train", free=free)


def test_the_address_pool_comes_from_the_config(write_config):
    cfg = load_config(
        write_config(
            {"block": {"address_pool": {"first": "192.168.56.150", "last": "192.168.56.160"}}}
        )
    )
    assert cfg.block.address_pool == tuple(f"192.168.56.{n}" for n in range(150, 161))


@pytest.mark.parametrize(
    "pool",
    [
        {"first": "192.168.56.100", "last": "192.168.56.110"},  # holds .101 and .102
        {"first": "192.168.56.102", "last": "192.168.56.102"},
        {"first": "192.168.56.200", "last": "192.168.56.255"},  # broadcast
        {"first": "192.168.57.10", "last": "192.168.57.20"},
        {"first": "10.0.0.1", "last": "10.0.0.9"},
        {"first": "192.168.56.200", "last": "192.168.56.150"},
        {"first": "not-an-address", "last": "192.168.56.150"},
    ],
)
def test_a_bad_address_pool_is_rejected(write_config, pool):
    with pytest.raises(ConfigError, match="block.address_pool"):
        load_config(write_config({"block": {"address_pool": pool}}))


def test_a_pool_built_in_code_cannot_hold_the_attacker_or_target(cfg):
    with pytest.raises(ConfigError, match="block.address_pool"):
        replace(cfg.block, address_pool=("192.168.56.130", "192.168.56.101"))
    with pytest.raises(ConfigError, match="block.address_pool"):
        BlockConfig(address_pool=("192.168.56.102",))


@pytest.mark.parametrize(
    "block",
    [
        {"gap_seconds": [60, 20]},
        {"gap_seconds": [-1, 20]},
        {"browse_seconds": [0, 60]},
        {"tail_seconds": "600"},
        {"train": {"attacks_per_label": 0}},
        {"lanes": {}},
    ],
)
def test_bad_block_settings_are_rejected(write_config, block):
    with pytest.raises(ConfigError, match="block"):
        load_config(write_config({"block": block}))
