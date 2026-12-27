import csv
import json

import numpy as np
import pytest

from cyberledger_ai.anomaly_model import load_anomaly_model
from model import compare_classifiers as train

COLUMNS = ["ip", "ts", "session_id", "label", "rule_score", *train.FEATURES]


def write_table(path, *, sessions=12, seed=1):
    """Normal sessions browse; attacks fail logins. Attack sessions have fewer rows."""
    rng = np.random.default_rng(seed)
    with path.open("w", newline="") as file:
        writer = csv.DictWriter(file, COLUMNS)
        writer.writeheader()
        for index in range(sessions * 2):
            attack = index % 2 == 1
            for step in range(1, 6 if attack else 21):
                row = dict.fromkeys(train.FEATURES, 0.0)
                row |= {"total_events": step * 3 + rng.integers(0, 3), "minutes_active": step}
                row |= {"auth_failures": step * 8} if attack else {"http_responses": step * 3}
                writer.writerow(
                    row
                    | {
                        "ip": f"192.168.56.{index + 1}",
                        "ts": "",
                        "session_id": f"s{index}",
                        "label": "brute_force" if attack else "normal",
                        "rule_score": 60 if attack else 14,
                    }
                )
    return path


def test_two_labs_with_the_same_ids_stay_separate(tmp_path):
    path = write_table(tmp_path / "lab.csv")
    table = train.read_tables([("lab1", path), ("lab2", path)])
    assert len(np.unique(table.session)) == len(np.unique(table.address)) == 48


def test_a_normal_address_recorded_past_midnight_counts_once():
    row = {"ip": "192.168.56.115", "label": "normal", "session_id": "before"}
    assert train.session_key("lab1", row) == train.session_key("lab1", row | {"session_id": "after"})


def test_every_session_weighs_the_same_within_its_side(tmp_path):
    table = train.read_tables([("lab1", write_table(tmp_path / "lab.csv"))])
    weights = train.session_weights(table)
    totals = {s: weights[table.session == s].sum() for s in np.unique(table.session)}
    assert np.allclose(list(totals.values()), next(iter(totals.values())))
    assert weights[table.attack].sum() == pytest.approx(weights[~table.attack].sum())


def test_threshold_lets_only_the_allowed_share_of_normal_sessions_through():
    peaks = np.arange(100) / 100
    assert (peaks >= train.threshold_for(peaks, 0.05)).sum() == 5
    assert (peaks >= train.threshold_for(peaks, 0.0)).sum() == 0


def test_held_out_scores_never_come_from_a_model_that_saw_the_address(tmp_path):
    table = train.read_tables([("lab1", write_table(tmp_path / "lab.csv"))])
    seen = lambda model, x: np.isin(x[:, 0], model).astype(float)  # noqa: E731
    marked = train.Table(
        np.unique(table.address, return_inverse=True)[1][:, None].astype(float),
        table.label, table.session, table.address, table.rule_score,
    )  # fmt: skip
    kind = train.Kind(fit=lambda part: np.unique(part.x[:, 0]), raw_score=seen)
    assert train.held_out_scores(kind, marked).max() == 0


def test_a_sure_model_lowers_only_medium_scores_without_probes():
    x = np.zeros((4, len(train.FEATURES)))
    x[3, train.FEATURES.index("sensitive_probes")] = 1
    ids = np.arange(4).astype(str)
    table = train.Table(x, ids, ids, ids, rule_score=np.array([40, 64, 65, 50]))
    sure = np.full(4, 0.1)
    opened = train.flags_for(table, sure, 0.2, 0.9, 0.98)["rules + model"]
    assert opened.tolist() == [False, False, True, True]
    assert train.flags_for(table, sure, None, 0.9, 0.98)["rules + model"].all()


def test_training_writes_models_that_the_app_loads_and_that_catch_the_attack(tmp_path):
    source = write_table(tmp_path / "train.csv")
    held_back = write_table(tmp_path / "test.csv", seed=2)
    out = tmp_path / "out"
    train.main(["--train", f"lab1={source}", "--test", f"lab1={held_back}", "--out", str(out)])
    results = json.loads((out / "results.json").read_text())
    assert results["test"]["rules"] == {"brute_force": [12, 12], "normal": [0, 12]}
    attack = dict.fromkeys(train.FEATURES, 0.0)
    attack |= {"total_events": 13, "minutes_active": 4, "auth_failures": 32}
    for name in train.KINDS:
        model = load_anomaly_model(out / name)
        assert model is not None
        assert 0 <= model.metadata.threshold <= model.metadata.threshold_high <= 1
        if name == "isolation_forest":
            continue  # it can't use auth_failures, which is 0 in every normal row here
        assert results["test"][f"{name}: model"]["brute_force"] == [12, 12]
        result = model.score(attack)
        assert result is not None and result.score >= result.threshold
