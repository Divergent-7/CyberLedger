"""Train and compare the models that the app does not use, for the report (#51).

    uv --directory apps/ai run python -m model.compare_classifiers \
        --train lab1=/data/lab1-train.csv --out /data/classifiers

The app uses the one-class SVM of `model.train`. Gradient boosting was as good on attack types it
was trained on, but it missed new types, and could cancel a correct alert for one.

Repeat --train for a second lab. Choose settings on the train tables only. Add
--test lab1=... once, at the end: the test block must not influence any choice.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from cyberledger_ai.anomaly_model import load_anomaly_model

FEATURES = [
    "total_events",
    "minutes_active",
    "events_per_min",
    "firewall_blocks",
    "http_responses",
    "http_4xx",
    "auth_failures",
    "auth_successes",
    "error_ratio",
    "distinct_layers",
    "distinct_ports",
    "distinct_paths",
    "distinct_usernames",
    "sensitive_probes",
]
SEED = 7
FOLDS = 5
NORMAL = "normal"
# INCIDENT_CREATION_THRESHOLD in apps/api/src/correlation/fallback-scorer.ts.
RULE_THRESHOLD = 40
# MODEL_LOWERS_BELOW in apps/api/src/correlation/model-score.ts.
LOWERS_BELOW = 65
# Below this attack probability the model may keep a medium rule score from opening an incident.
# Chosen on both labs' train blocks: at 0.2 no attack was lost and none was reported more than
# 21 s later, also when training on one lab and testing on the other.
THRESHOLD_LOW = 0.2
# Share of normal sessions that may cross each threshold on the train block.
FALSE_ALARM_SHARE = 0.05
FALSE_ALARM_SHARE_HIGH = 0.02


@dataclass(frozen=True)
class Table:
    x: np.ndarray
    label: np.ndarray
    session: np.ndarray
    # One address can browse first and attack later, and its attack rows still hold the
    # browsing. Folds split by address, so both parts stay on the same side.
    address: np.ndarray
    rule_score: np.ndarray

    @property
    def attack(self) -> np.ndarray:
        return self.label != NORMAL

    def where(self, mask: np.ndarray) -> Table:
        return Table(*(getattr(self, name)[mask] for name in self.__dataclass_fields__))


def session_key(lab: str, row: dict[str, str]) -> str:
    """`lab export` starts a new normal session at midnight. Count a normal address once."""
    return f"{lab}:{NORMAL}:{row['ip']}" if row["label"] == NORMAL else f"{lab}:{row['session_id']}"


def read_tables(
    sources: Sequence[tuple[str, Path]], features: Sequence[str] = tuple(FEATURES)
) -> Table:
    """One table. The lab name goes in front of ids, because both labs use the same addresses."""
    rows: list[tuple[str, dict[str, str]]] = []
    for lab, path in sources:
        with path.open(newline="") as file:
            rows += [(lab, row) for row in csv.DictReader(file)]
    if not rows:
        raise SystemExit("the tables have no rows")
    x = np.array([[float(row[name]) for name in features] for _, row in rows])
    if not np.isfinite(x).all():
        raise SystemExit("a table has a missing or non-finite input")
    return Table(
        x=x,
        label=np.array([row["label"] for _, row in rows]),
        session=np.array([session_key(lab, row) for lab, row in rows]),
        address=np.array([f"{lab}:{row['ip']}" for lab, row in rows]),
        rule_score=np.array([float(row["rule_score"]) for _, row in rows]),
    )


def session_weights(table: Table) -> np.ndarray:
    """Every session weighs the same, and so do attacks and normal traffic as a whole."""
    _, index, counts = np.unique(table.session, return_inverse=True, return_counts=True)
    weights = 1 / counts[index]
    for side in (table.attack, ~table.attack):
        if side.any():
            weights[side] /= weights[side].sum()
    return weights * len(weights) / weights.sum()


def fit_isolation_forest(table: Table) -> Any:
    normal = table.where(~table.attack)
    return IsolationForest(n_estimators=300, random_state=SEED).fit(
        normal.x, sample_weight=session_weights(normal)
    )


def fit_gradient_boosting(table: Table) -> Any:
    model = HistGradientBoostingClassifier(
        max_iter=150, learning_rate=0.05, max_leaf_nodes=8, l2_regularization=1.0, random_state=SEED
    )
    return model.fit(table.x, table.attack, sample_weight=session_weights(table))


def fit_logistic_regression(table: Table) -> Any:
    model = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000))
    weights = session_weights(table)
    return model.fit(table.x, table.attack, logisticregression__sample_weight=weights)


def anomaly(model: Any, x: np.ndarray) -> np.ndarray:
    return -model.score_samples(x)


def probability(model: Any, x: np.ndarray) -> np.ndarray:
    return model.predict_proba(x)[:, 1]


@dataclass(frozen=True)
class Kind:
    fit: Callable[[Table], Any]
    raw_score: Callable[[Any, np.ndarray], np.ndarray]


KINDS = {
    "isolation_forest": Kind(fit_isolation_forest, anomaly),
    "gradient_boosting": Kind(fit_gradient_boosting, probability),
    "logistic_regression": Kind(fit_logistic_regression, probability),
}


def held_out_scores(kind: Kind, table: Table) -> np.ndarray:
    """Every row scored by a model that never saw its address."""
    scores = np.empty(len(table.label))
    folds = StratifiedGroupKFold(n_splits=FOLDS, shuffle=True, random_state=SEED)
    for train, held_out in folds.split(table.x, table.label, groups=table.address):
        scores[held_out] = kind.raw_score(kind.fit(table.where(train)), table.x[held_out])
    return scores


def session_peaks(table: Table, scores: np.ndarray) -> dict[str, np.ndarray]:
    """Each session's highest score, per label: a session counts as flagged if any row is."""
    peaks: dict[str, np.ndarray] = {}
    for label in np.unique(table.label):
        rows = table.label == label
        _, index = np.unique(table.session[rows], return_inverse=True)
        highest = np.full(index.max() + 1, -np.inf)
        np.maximum.at(highest, index, scores[rows])
        peaks[str(label)] = highest
    return peaks


def threshold_for(normal_peaks: np.ndarray, share: float) -> float:
    """The lowest threshold that at most `share` of the normal sessions reach."""
    allowed = int(share * len(normal_peaks))
    return float(np.nextafter(np.sort(normal_peaks)[::-1][allowed], np.inf))


def flagged_sessions(table: Table, flagged: np.ndarray) -> dict[str, tuple[int, int]]:
    return {
        label: (int(peaks.sum()), len(peaks))
        for label, peaks in session_peaks(table, flagged.astype(float)).items()
    }


def report(title: str, table: Table, flags: dict[str, np.ndarray]) -> dict[str, Any]:
    results = {name: flagged_sessions(table, flagged) for name, flagged in flags.items()}
    labels = [label for label in np.unique(table.label) if label != NORMAL] + [NORMAL]
    print(f"\n{title}: sessions flagged ('normal' = false alarms)")
    print(f"{'':34}" + "".join(f"{label[:16]:>18}" for label in labels))
    for name, counts in results.items():
        cells = "".join(f"{f'{counts[label][0]}/{counts[label][1]}':>18}" for label in labels)
        print(f"{name:34}{cells}")
    return results


def threshold_low(name: str, threshold: float) -> float | None:
    """An Isolation Forest never saw an attack, so it can't say that something isn't one."""
    return None if name == "isolation_forest" else min(THRESHOLD_LOW, threshold)


def flags_for(
    table: Table, scores: np.ndarray, low: float | None, middle: float, high: float
) -> dict[str, np.ndarray]:
    """`rules + model` is what opens an incident in the app: see combineScores in model-score.ts.

    The table has no rule signals. Of the ones the app never lowers, it only shows the probes.
    """
    opens = table.rule_score >= RULE_THRESHOLD
    if low is not None:
        probes = table.x[:, FEATURES.index("sensitive_probes")] > 0
        opens = opens & ~((table.rule_score < LOWERS_BELOW) & ~probes & (scores < low))
    return {"model": scores >= middle, "rules + model": opens | (scores >= high)}


def save(
    out: Path, name: str, model: Any, low: float, high: float, normal_raw: np.ndarray, source: str
) -> None:
    out.mkdir(parents=True, exist_ok=True)
    metadata: dict[str, Any] = {
        "model_type": name,
        "dummy": False,
        "trained_on": source,
        "threshold_low": threshold_low(name, low),
        "threshold": low,
        "threshold_high": high,
        "sklearn_version": sklearn.__version__,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "score_method": "predict_proba",
    }
    if name == "isolation_forest":
        quantiles = np.percentile(normal_raw, range(101))
        scale = np.linspace(0, 1, 101)
        metadata |= {
            "score_method": "normal_quantiles",
            "normal_quantiles": quantiles.tolist(),
            "threshold": float(np.interp(low, quantiles, scale)),
            "threshold_high": float(np.interp(high, quantiles, scale)),
        }
    joblib.dump(model, out / "model.joblib")
    (out / "features.json").write_text(json.dumps(FEATURES, indent=2) + "\n")
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    if load_anomaly_model(out) is None:
        raise SystemExit(f"the saved model in {out} doesn't load in the app")


def lab_table(value: str) -> tuple[str, Path]:
    lab, separator, path = value.partition("=")
    if not (lab and separator and path):
        raise argparse.ArgumentTypeError(f"expected <lab>=<file.csv>, got {value!r}")
    return lab, Path(path)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--train", type=lab_table, action="append", required=True)
    parser.add_argument("--test", type=lab_table, action="append", default=[])
    parser.add_argument("--out", type=Path, required=True, help="one folder per model goes here")
    args = parser.parse_args(argv)

    train = read_tables(args.train)
    test = read_tables(args.test) if args.test else None
    train_flags = {"rules": train.rule_score >= RULE_THRESHOLD}
    test_flags = {"rules": test.rule_score >= RULE_THRESHOLD} if test else {}
    for name, kind in KINDS.items():
        raw = held_out_scores(kind, train)
        normal_peaks = session_peaks(train, raw)[NORMAL]
        low = threshold_for(normal_peaks, FALSE_ALARM_SHARE)
        high = threshold_for(normal_peaks, FALSE_ALARM_SHARE_HIGH)
        model = kind.fit(train)
        for flag, value in flags_for(train, raw, threshold_low(name, low), low, high).items():
            train_flags[f"{name}: {flag}"] = value
        if test:
            test_raw = kind.raw_score(model, test.x)
            for flag, value in flags_for(
                test, test_raw, threshold_low(name, low), low, high
            ).items():
                test_flags[f"{name}: {flag}"] = value
        source = ", ".join(f"{lab} ({path.name})" for lab, path in args.train)
        save(args.out / name, name, model, low, high, raw[~train.attack], source)

    results = {"train_held_out": report("Train block, held-out addresses", train, train_flags)}
    if test:
        results["test"] = report("Test block", test, test_flags)
    (args.out / "results.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
