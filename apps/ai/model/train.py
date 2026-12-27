"""Train the model the app uses: a one-class SVM that only learns what normal traffic looks like.

    uv --directory apps/ai run python -m model.train \
        --train lab1=/data/lab1-train.csv --train lab2=/data/lab2-train.csv --out /data/model

It catches attacks of a kind nobody recorded, which classifiers trained on attacks miss
(`model.compare_classifiers`). It believes every `normal` row it is given: with five attacks hidden among them it missed most
attacks. So train it on lab recordings only, never on traffic from a live server.

--check lab1=... reports on another table and changes nothing.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.model_selection import KFold
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import OneClassSVM

from cyberledger_ai.anomaly_model import load_anomaly_model
from model.compare_classifiers import (
    FALSE_ALARM_SHARE,
    FALSE_ALARM_SHARE_HIGH,
    FOLDS,
    LOWERS_BELOW,
    NORMAL,
    RULE_THRESHOLD,
    SEED,
    Table,
    anomaly,
    lab_table,
    read_tables,
    report,
    session_peaks,
    threshold_for,
)

# What an address did, not how much traffic it sent: a busy visitor is not an attacker.
FEATURES = (
    "distinct_ports",
    "sensitive_probes",
    "blocked_ports",
    "distinct_4xx_paths",
    "peak_4xx_5m",
    "login_attempts",
    "login_attempts_peak_1m",
    "fast_login_attempts",
    "login_attempt_usernames",
    "login_failure_streak_minutes",
)
ROWS_PER_ADDRESS = 40
# Normal users never send a sensitive probe, so its spread is 0. This keeps one probe from
# counting as infinitely unusual.
MIN_SCALE = 0.3


def evenly_spaced_rows(table: Table) -> np.ndarray:
    """At most ROWS_PER_ADDRESS rows of each address, so a busy one doesn't decide everything."""
    picked = []
    for address in np.unique(table.address):
        rows = np.flatnonzero(table.address == address)
        steps = np.linspace(0, len(rows) - 1, ROWS_PER_ADDRESS).astype(int)
        picked.append(rows[np.unique(steps)])
    return table.x[np.concatenate(picked)]


def fit(table: Table) -> Pipeline:
    """Fits on the normal rows of `table`. Attack rows are ignored."""
    rows = evenly_spaced_rows(table.where(~table.attack))
    logs = FunctionTransformer(np.log1p)
    scaler = StandardScaler().fit(logs.fit_transform(rows))
    # Not from scaler.scale_: scikit-learn already turned a spread of 0 into 1 there.
    scaler.scale_ = np.maximum(np.sqrt(scaler.var_), MIN_SCALE)
    svm = OneClassSVM(nu=0.02, gamma=0.05).fit(scaler.transform(logs.transform(rows)))
    return make_pipeline(logs, scaler, svm)


def held_out_scores(table: Table) -> np.ndarray:
    """Every row scored by a model that never saw its address."""
    scores = np.empty(len(table.label))
    addresses = np.unique(table.address)
    for train, held_out in KFold(FOLDS, shuffle=True, random_state=SEED).split(addresses):
        rows = np.isin(table.address, addresses[held_out])
        scores[rows] = anomaly(fit(table.where(np.isin(table.address, addresses[train]))), table.x[rows])
    return scores


def save(out: Path, model: Pipeline, table: Table, scores: np.ndarray, source: str) -> None:
    peaks = session_peaks(table, scores)[NORMAL]
    quantiles = np.percentile(scores[~table.attack], range(101))
    to_score = lambda raw: float(np.interp(raw, quantiles, np.linspace(0, 1, 101)))  # noqa: E731
    threshold = to_score(threshold_for(peaks, FALSE_ALARM_SHARE))
    metadata = {
        "model_type": "one_class_svm",
        "trained_on": source,
        # What it does not flag, it knows from normal traffic. So below the same limit it may
        # keep a medium rule score from opening an incident.
        "threshold_low": threshold,
        "threshold": threshold,
        "threshold_high": to_score(threshold_for(peaks, FALSE_ALARM_SHARE_HIGH)),
        "sklearn_version": sklearn.__version__,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "score_method": "normal_quantiles",
        "normal_quantiles": quantiles.tolist(),
    }
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "model.joblib")
    (out / "features.json").write_text(json.dumps(FEATURES, indent=2) + "\n")
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    if load_anomaly_model(out) is None:
        raise SystemExit(f"the saved model in {out} doesn't load in the app")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--train", type=lab_table, action="append", required=True)
    parser.add_argument("--check", type=lab_table, action="append", default=[])
    parser.add_argument("--out", type=Path, required=True, help="folder for the three model files")
    args = parser.parse_args(argv)

    train = read_tables(args.train, FEATURES)
    scores = held_out_scores(train)
    peaks = session_peaks(train, scores)[NORMAL]
    low = threshold_for(peaks, FALSE_ALARM_SHARE)
    high = threshold_for(peaks, FALSE_ALARM_SHARE_HIGH)
    model = fit(train)
    save(args.out, model, train, scores, ", ".join(f"{lab} ({path.name})" for lab, path in args.train))

    def flags(table: Table, raw: np.ndarray) -> dict[str, np.ndarray]:
        """`rules + model` is what opens an incident in the app: see combineScores in model-score.ts.

        The table has no rule signals. Of the ones the app never lowers, it only shows the probes.
        """
        rules = table.rule_score >= RULE_THRESHOLD
        probes = table.x[:, FEATURES.index("sensitive_probes")] > 0
        lowered = (table.rule_score < LOWERS_BELOW) & ~probes & (raw < low)
        return {"rules": rules, "model": raw >= low, "rules + model": (rules & ~lowered) | (raw >= high)}

    report("Train tables, held-out addresses", train, flags(train, scores))
    if args.check:
        check = read_tables(args.check, FEATURES)
        report("Check tables", check, flags(check, anomaly(model, check.x)))


if __name__ == "__main__":
    main()
