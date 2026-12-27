import csv
import json

import numpy as np

from cyberledger_ai.anomaly_model import load_anomaly_model
from model import train_outlier


def write_table(path, *, addresses=30, seed=1):
    """Normal addresses hit a few missing pages. Every third address sends SQL injection."""
    rng = np.random.default_rng(seed)
    columns = ["ip", "ts", "session_id", "label", "rule_score", *train_outlier.FEATURES]
    with path.open("w", newline="") as file:
        writer = csv.DictWriter(file, columns)
        writer.writeheader()
        for index in range(addresses):
            attack = index % 3 == 2
            for _ in range(10):
                missing = int(rng.integers(0, 5))
                row = dict.fromkeys(train_outlier.FEATURES, 0) | {"distinct_ports": 1}
                row |= {"distinct_4xx_paths": missing, "peak_4xx_5m": missing}
                row |= {"sensitive_probes": 20 if attack else 0}
                row |= {"ip": f"192.168.56.{index}", "ts": "", "session_id": f"s{index}"}
                row |= {"label": "sql_injection" if attack else "normal", "rule_score": 0}
                writer.writerow(row)
    return path


def test_it_learns_only_from_normal_rows_and_catches_an_attack_it_never_saw(tmp_path, capsys):
    source = write_table(tmp_path / "train.csv")
    check = write_table(tmp_path / "check.csv", seed=2)
    out = tmp_path / "outlier"
    train_outlier.main(["--train", f"lab1={source}", "--check", f"lab2={check}", "--out", str(out)])

    model = load_anomaly_model(out)
    assert json.loads((out / "features.json").read_text()) == list(train_outlier.FEATURES)
    assert model.metadata.threshold <= model.metadata.threshold_high <= 1
    normal = dict.fromkeys(train_outlier.FEATURES, 0) | {"distinct_ports": 1}
    assert model.score(normal).score < model.metadata.threshold
    assert model.score(normal | {"sensitive_probes": 20}).score >= model.metadata.threshold_high
    strict = [line for line in capsys.readouterr().out.splitlines() if "threshold_high" in line]
    assert [line.split()[2] for line in strict] == ["10/10", "10/10"]


def test_an_input_that_never_varies_in_normal_traffic_keeps_the_small_scale(tmp_path):
    table = train_outlier.read_tables(
        [("lab1", write_table(tmp_path / "t.csv"))], train_outlier.FEATURES
    )
    scale = train_outlier.fit(table).named_steps["standardscaler"].scale_
    assert scale[train_outlier.FEATURES.index("sensitive_probes")] == train_outlier.MIN_SCALE
