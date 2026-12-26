"""Train the dummy anomaly model from made-up normal rows, in the #50 file format.

It lets the backend load and score a model (#53) before the lab recording exists.
The real model replaces these three files with no code changes.

    uv --directory apps/ai run python -m model.train_dummy
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from cyberledger_ai.anomaly_model import load_anomaly_model

HERE = Path(__file__).resolve().parent
FEATURES = json.loads((HERE / "features.json").read_text())
THRESHOLD = 0.95
THRESHOLD_HIGH = 0.99
SEED = 7


def normal_rows(rng: np.random.Generator, count: int) -> np.ndarray:
    """Rows shaped like the lab's four normal users over one hour."""
    http = rng.integers(0, 120, count)
    ssh_ok = rng.integers(0, 6, count) * (rng.random(count) < 0.3)
    ssh_fail = rng.integers(0, 4, count) * (ssh_ok > 0)
    firewall = rng.integers(0, 4, count) * (rng.random(count) < 0.4)
    total = http + ssh_ok + ssh_fail + firewall + 1
    minutes = rng.uniform(1, 60, count)
    http_4xx = rng.binomial(http, 0.1)
    columns = {
        "total_events": total,
        "minutes_active": minutes,
        "events_per_min": total / minutes,
        "firewall_blocks": firewall,
        "http_responses": http,
        "http_4xx": http_4xx,
        "auth_failures": ssh_fail,
        "auth_successes": ssh_ok,
        "error_ratio": np.divide(http_4xx, http, out=np.zeros(count), where=http > 0),
        "distinct_layers": 1 + (ssh_ok > 0) + (firewall > 0),
        "distinct_ports": (ssh_ok > 0) + (firewall > 0),
        "distinct_paths": np.minimum(http, rng.integers(1, 36, count)),
        "distinct_usernames": (ssh_ok > 0) + (rng.random(count) < 0.1) * (ssh_ok > 0),
        "sensitive_probes": np.zeros(count),
    }
    return np.column_stack([columns[name] for name in FEATURES]).astype(float)


def main() -> None:
    rng = np.random.default_rng(SEED)
    model = IsolationForest(random_state=SEED)
    model.fit(normal_rows(rng, 4000))
    quantiles = np.percentile(-model.score_samples(normal_rows(rng, 2000)), range(101))

    joblib.dump(model, HERE / "model.joblib")
    metadata = {
        "model_type": "isolation_forest",
        "dummy": True,
        "trained_on": "made-up normal rows from train_dummy.py, not lab data",
        "threshold": THRESHOLD,
        "threshold_high": THRESHOLD_HIGH,
        "sklearn_version": sklearn.__version__,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "score_method": "normal_quantiles",
        "normal_quantiles": [round(float(q), 6) for q in quantiles],
    }
    (HERE / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")

    brute_force = dict.fromkeys(FEATURES, 0.0) | {
        "total_events": 40, "minutes_active": 2, "events_per_min": 20, "auth_failures": 40,
        "distinct_layers": 1, "distinct_ports": 1, "distinct_usernames": 3,
    }
    normal = dict(zip(FEATURES, normal_rows(np.random.default_rng(SEED + 1), 1)[0]))
    saved = load_anomaly_model(HERE, allow_dummy=True)
    if saved is None:
        raise SystemExit("the saved model doesn't load")
    normal_score = saved.score(normal).score
    attack_score = saved.score(brute_force).score
    print(f"normal row scores {normal_score:.2f}, brute-force row scores {attack_score:.2f}")
    if not normal_score < THRESHOLD <= attack_score:
        raise SystemExit(f"the threshold {THRESHOLD} doesn't separate the two rows")


if __name__ == "__main__":
    main()
