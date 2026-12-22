import random
from collections import Counter
from datetime import datetime, timedelta

import pytest

from attack_runner import (
    LABELS,
    LabScheduler,
    load_state,
    record_session,
    save_state,
)
from helpers import make_state, simulate_days

MIN_GAP = timedelta(minutes=65)
MAX_GAP = timedelta(minutes=110)


def test_three_day_schedule_meets_all_constraints(cfg):
    sessions, state = simulate_days(cfg, days=3, seed=2026)
    assert len(sessions) == 3 * len(LABELS) * 2

    per_day = {}
    for nxt, end in sessions:
        day = nxt.start_at.date()
        per_day.setdefault(day, []).append((nxt, end))
        assert end.date() == day
        assert nxt.infeasible is False

    assert len(per_day) == 3
    for day, day_sessions in per_day.items():
        counts = Counter(nxt.label for nxt, _ in day_sessions)
        assert counts == Counter({label: 2 for label in LABELS})
        # Chronological order and gaps between end and next start.
        for (prev, prev_end), (nxt, _end) in zip(
            day_sessions, day_sessions[1:]
        ):
            assert prev.start_at <= prev_end
            gap = nxt.start_at - prev_end
            assert MIN_GAP <= gap <= MAX_GAP

    # Gaps across midnight also respect the 65-minute rule.
    for (prev, prev_end), (nxt, _end) in zip(sessions, sessions[1:]):
        assert nxt.start_at - prev_end >= MIN_GAP

    # Every recorded count matches the simulated sessions.
    for day, day_sessions in per_day.items():
        assert state["days"][day.isoformat()] == {
            label: 2 for label in LABELS
        }


def test_schedule_is_randomised_and_varies_speeds(cfg):
    sessions_a, _ = simulate_days(cfg, days=3, seed=1)
    sessions_b, _ = simulate_days(cfg, days=3, seed=2)
    labels_a = [nxt.label for nxt, _ in sessions_a]
    labels_b = [nxt.label for nxt, _ in sessions_b]
    assert labels_a != labels_b
    day_one_gaps = {
        round((sessions_a[i + 1][0].start_at - sessions_a[i][1]).total_seconds())
        for i in range(9)
    }
    assert len(day_one_gaps) > 1


def test_completed_day_returns_none(cfg):
    state = make_state()
    state["days"]["2026-12-20"] = {label: 2 for label in LABELS}
    scheduler = LabScheduler(cfg, state, random.Random(1))
    assert scheduler.remaining_labels(datetime(2026, 12, 20).date()) == []
    assert scheduler.next_session(datetime(2026, 12, 20, 12, 0)) is None


def test_resume_mid_day_keeps_counts_and_65_minute_gap(cfg, tmp_path):
    state = make_state()
    scheduler = LabScheduler(cfg, state, random.Random(11))
    now = datetime(2026, 12, 20, 0, 0, 0)
    first = []
    for _ in range(3):
        nxt = scheduler.next_session(now)
        assert nxt is not None
        end = nxt.start_at + timedelta(
            seconds=cfg.estimated_durations_seconds[nxt.label]
        )
        record_session(state, nxt.label, nxt.start_at, end)
        first.append((nxt.label, nxt.start_at, end))
        now = end

    state_path = tmp_path / "state.json"
    save_state(state_path, state)
    loaded = load_state(state_path)
    assert loaded["days"]["2026-12-20"] == state["days"]["2026-12-20"]
    assert loaded["last_end_epoch"] == pytest.approx(
        state["last_end_epoch"], abs=1e-6
    )

    resumed = LabScheduler(cfg, loaded, random.Random(99))
    prev_end = first[-1][2]
    now = prev_end + timedelta(seconds=30)
    seen = []
    for _ in range(20):
        nxt = resumed.next_session(now)
        if nxt is None:
            break
        gap = nxt.start_at - prev_end
        assert gap >= MIN_GAP
        end = nxt.start_at + timedelta(
            seconds=cfg.estimated_durations_seconds[nxt.label]
        )
        record_session(loaded, nxt.label, nxt.start_at, end)
        seen.append(nxt.label)
        prev_end = end
        now = end
    assert len(seen) == 7
    counts = Counter([label for label, _, _ in first] + seen)
    assert counts == Counter({label: 2 for label in LABELS})
    assert loaded["days"]["2026-12-20"] == {label: 2 for label in LABELS}


def test_resume_after_long_pause_starts_within_jitter(cfg):
    state = make_state()
    state["last_end_epoch"] = datetime(2026, 12, 19, 22, 0).timestamp()
    scheduler = LabScheduler(cfg, state, random.Random(3))
    now = datetime(2026, 12, 20, 0, 10)
    nxt = scheduler.next_session(now)
    assert nxt is not None
    assert now < nxt.start_at <= now + timedelta(
        seconds=cfg.schedule.start_jitter_seconds
    )
    assert nxt.start_at - datetime(2026, 12, 19, 22, 0) >= MIN_GAP


def test_resume_when_day_already_has_some_labels(cfg):
    state = make_state()
    state["days"]["2026-12-20"] = {
        "port_scan": 2,
        "brute_force": 2,
        "slow_brute_force": 0,
        "sql_injection": 0,
        "web_scan": 0,
    }
    state["last_end_epoch"] = datetime(2026, 12, 19, 20, 0).timestamp()
    scheduler = LabScheduler(cfg, state, random.Random(5))
    now = datetime(2026, 12, 20, 0, 0)
    seen = []
    for _ in range(20):
        nxt = scheduler.next_session(now)
        if nxt is None:
            break
        assert nxt.label not in ("port_scan", "brute_force")
        end = nxt.start_at + timedelta(
            seconds=cfg.estimated_durations_seconds[nxt.label]
        )
        record_session(state, nxt.label, nxt.start_at, end)
        seen.append(nxt.label)
        now = end
    assert Counter(seen) == Counter(
        {"slow_brute_force": 2, "sql_injection": 2, "web_scan": 2}
    )
    assert state["days"]["2026-12-20"]["port_scan"] == 2
    assert state["days"]["2026-12-20"]["web_scan"] == 2


def test_previous_days_counts_stay_separate_from_new_day(cfg):
    sessions, state = simulate_days(cfg, days=2, seed=42)
    days = sorted(state["days"])
    assert days == ["2026-12-20", "2026-12-21"]
    for day in days:
        assert state["days"][day] == {label: 2 for label in LABELS}
        day_sessions = [
            (nxt, end)
            for nxt, end in sessions
            if nxt.start_at.date().isoformat() == day
        ]
        assert len(day_sessions) == 10
        for nxt, end in day_sessions:
            assert nxt.start_at.date().isoformat() == day
            assert end.date().isoformat() == day


def test_late_start_is_flagged_infeasible(cfg):
    state = make_state()
    scheduler = LabScheduler(cfg, state, random.Random(1))
    now = datetime(2026, 12, 20, 23, 0)
    nxt = scheduler.next_session(now)
    assert nxt is not None
    assert nxt.infeasible is True
    assert nxt.start_at >= now


def test_state_save_and_load_roundtrip(tmp_path):
    state = make_state()
    start = datetime(2026, 12, 20, 10, 0)
    end = datetime(2026, 12, 20, 10, 7, 30)
    record_session(state, "port_scan", start, end)
    path = tmp_path / "state.json"
    save_state(path, state)
    assert not (tmp_path / "state.json.tmp").exists()
    loaded = load_state(path)
    assert loaded["days"]["2026-12-20"] == {"port_scan": 1}
    assert loaded["sessions_recorded"] == 1
    assert loaded["last_end_epoch"] == pytest.approx(end.timestamp(), abs=1e-6)
    assert load_state(tmp_path / "absent.json")["days"] == {}
