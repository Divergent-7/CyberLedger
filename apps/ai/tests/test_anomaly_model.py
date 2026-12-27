"""Model loading and scoring, with small real scikit-learn models on disk."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pytest
import sklearn
from fastapi.testclient import TestClient
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest

from cyberledger_ai.anomaly_model import load_anomaly_model
from cyberledger_ai.app import create_app
from cyberledger_ai.config import AiServiceConfig

FEATURES = ["auth_failures", "distinct_paths"]
NORMAL = {"auth_failures": 1.0, "distinct_paths": 5.0}
ATTACK = {"auth_failures": 60.0, "distinct_paths": 50.0}


@pytest.fixture
def model_dir(tmp_path: Path) -> Path:
    """An Isolation Forest whose normal rows have about 1 failure and 5 paths."""
    rng = np.random.default_rng(1)
    # High values are rare. A forest scores anything past the highest one it saw like that one.
    rows = np.column_stack([rng.normal(1, 0.5, 500), rng.normal(5, 2, 500)])
    model = IsolationForest(random_state=1).fit(rows)
    joblib.dump(model, tmp_path / "model.joblib")
    (tmp_path / "features.json").write_text(json.dumps(FEATURES))
    write_metadata(
        tmp_path,
        threshold_low=0.2,
        threshold=0.9,
        threshold_high=0.99,
        sklearn_version=sklearn.__version__,
        score_method="normal_quantiles",
        normal_quantiles=np.percentile(-model.score_samples(rows), range(101)).tolist(),
    )
    return tmp_path


def write_metadata(directory: Path, **changes: object) -> None:
    path = directory / "metadata.json"
    current = json.loads(path.read_text()) if path.exists() else {}
    path.write_text(json.dumps(current | changes))


def test_an_unusual_row_scores_higher_than_a_normal_one(model_dir: Path) -> None:
    model = load_anomaly_model(model_dir)
    assert model.score(ATTACK).score == 1
    assert model.score(NORMAL).score < 0.9
    assert model.score(NORMAL).threshold == 0.9
    assert model.score(NORMAL).threshold_high == 0.99


def test_inputs_are_matched_by_name_and_extra_ones_are_ignored(model_dir: Path) -> None:
    model = load_anomaly_model(model_dir)
    shuffled = {"http_5xx": 7.0, "distinct_paths": 50.0, "auth_failures": 60.0}
    assert model.score(shuffled) == model.score(ATTACK)


def test_a_missing_input_gives_no_score(model_dir: Path) -> None:
    assert load_anomaly_model(model_dir).score({"auth_failures": 1.0}) is None


def test_a_classifier_scores_with_the_attack_probability(model_dir: Path) -> None:
    rows = np.array([[0, 5], [1, 5], [60, 5], [70, 5]] * 10, dtype=float)
    model = GradientBoostingClassifier(random_state=1).fit(rows, [0, 0, 1, 1] * 10)
    joblib.dump(model, model_dir / "model.joblib")
    write_metadata(model_dir, score_method="predict_proba", normal_quantiles=None)

    loaded = load_anomaly_model(model_dir)
    assert loaded.score(ATTACK).score > 0.9
    assert loaded.score(NORMAL).score < 0.1


@pytest.mark.parametrize(
    "break_it",
    [
        lambda d: (d / "model.joblib").unlink(),
        lambda d: (d / "model.joblib").write_bytes(b"not a model"),
        lambda d: (d / "features.json").write_text('["only_one"]'),
        lambda d: (d / "metadata.json").write_text("{"),
        lambda d: write_metadata(d, sklearn_version="0.0.1"),
        lambda d: write_metadata(d, normal_quantiles=[0.1, 0.2]),
        lambda d: write_metadata(d, threshold=0.995),
        lambda d: write_metadata(d, threshold_low=0.95),
        lambda d: write_metadata(d, dummy=True),
    ],
    ids=[
        "missing file",
        "broken file",
        "wrong input count",
        "broken metadata",
        "other scikit-learn version",
        "too few quantiles",
        "thresholds swapped",
        "low threshold above the others",
        "dummy",
    ],
)
def test_an_unusable_model_leaves_the_service_working_without_a_score(
    model_dir: Path, break_it
) -> None:
    break_it(model_dir)
    client = TestClient(create_app(AiServiceConfig(anomaly_model_dir=model_dir)))

    assert client.get("/health").json()["anomaly_model_loaded"] is False
    response = client.post("/ai/v1/analyze", json=analyze_payload(features=ATTACK))
    assert response.status_code == 200
    assert response.json()["model"] is None
    assert response.json()["ai_storyline"]


def test_analyze_returns_the_model_score_when_the_request_has_features(model_dir: Path) -> None:
    client = TestClient(create_app(AiServiceConfig(anomaly_model_dir=model_dir)))

    assert client.get("/health").json()["anomaly_model_loaded"] is True
    scored = client.post("/ai/v1/analyze", json=analyze_payload(features=ATTACK)).json()
    assert scored["model"] == {
        "score": 1.0,
        "threshold_low": 0.2,
        "threshold": 0.9,
        "threshold_high": 0.99,
    }
    # An API from before #53 sends no features.
    assert client.post("/ai/v1/analyze", json=analyze_payload()).json()["model"] is None


def test_the_committed_model_loads() -> None:
    directory = AiServiceConfig().anomaly_model_dir
    model = load_anomaly_model(directory)
    assert model is not None
    assert model.score(dict.fromkeys(model.features, 0.0)) is not None


def test_the_committed_model_knows_normal_users_from_attackers() -> None:
    model = load_anomaly_model(AiServiceConfig().anomaly_model_dir)
    visitor = dict.fromkeys(model.features, 0.0) | {
        "distinct_ports": 1, "distinct_4xx_paths": 2, "peak_4xx_5m": 2,
    }  # fmt: skip
    typo = visitor | {
        "login_attempts": 1, "login_attempts_peak_1m": 1, "login_attempt_usernames": 1,
    }  # fmt: skip
    assert model.score(visitor).score < model.metadata.threshold_low
    assert model.score(typo).score < model.metadata.threshold_low
    for attack in (
        {"sensitive_probes": 20},
        {"distinct_ports": 30, "blocked_ports": 30},
        {"distinct_4xx_paths": 50, "peak_4xx_5m": 400},
        {"login_attempts": 100, "login_attempts_peak_1m": 30, "login_failure_streak_minutes": 5},
    ):
        assert model.score(visitor | attack).score >= model.metadata.threshold_high


def analyze_payload(**extra: object) -> dict[str, object]:
    return {
        "organization_id": "22222222-2222-4222-8222-222222222222",
        "attacker_ip": "203.0.113.45",
        "profile": {
            "organizationId": "22222222-2222-4222-8222-222222222222",
            "ip": "203.0.113.45",
            "firstSeenAt": "2026-12-03T18:00:00.000Z",
            "lastSeenAt": "2026-12-03T18:10:00.000Z",
        },
        "rules": {"risk_score": 10, "severity": "low", "title": "Suspicious activity"},
        **extra,
    }
