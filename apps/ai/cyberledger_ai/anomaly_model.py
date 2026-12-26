"""Loads the anomaly model files agreed in #50 and scores one feature row, 0 to 1."""

from __future__ import annotations

import logging
import math
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import joblib
import numpy as np
import sklearn
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

from .schemas import ModelResult

logger = logging.getLogger(__name__)


class ModelMetadata(BaseModel):
    model_config = ConfigDict(extra="ignore")

    dummy: bool = False
    # Below this the model is sure the traffic is normal. None: it never lowers a rule score.
    threshold_low: float | None = Field(default=None, ge=0, le=1)
    threshold: float = Field(ge=0, le=1)
    threshold_high: float = Field(ge=0, le=1)
    sklearn_version: str
    score_method: Literal["predict_proba", "normal_quantiles"]
    normal_quantiles: list[float] | None = None

    @model_validator(mode="after")
    def _check_consistent(self) -> ModelMetadata:
        if self.threshold_high < self.threshold:
            raise ValueError("threshold_high is below threshold")
        if self.threshold_low is not None and self.threshold < self.threshold_low:
            raise ValueError("threshold is below threshold_low")
        if self.score_method == "normal_quantiles":
            quantiles = self.normal_quantiles or []
            if len(quantiles) != 101 or quantiles != sorted(quantiles):
                raise ValueError("normal_quantiles must be 101 ascending percentiles")
        return self


@dataclass(frozen=True)
class AnomalyModel:
    estimator: Any
    features: list[str]
    metadata: ModelMetadata

    def score(self, row: Mapping[str, float]) -> ModelResult | None:
        """None when an input is missing or isn't a finite number."""
        unusable = [name for name in self.features if not math.isfinite(row.get(name, math.nan))]
        if unusable:
            logger.warning("Model not scored: missing or non-finite inputs %s", unusable)
            return None
        inputs = np.array([[row[name] for name in self.features]])
        if self.metadata.score_method == "predict_proba":
            score = self.estimator.predict_proba(inputs)[0, 1]
        else:
            unusual = -self.estimator.score_samples(inputs)[0]
            score = np.interp(unusual, self.metadata.normal_quantiles, np.linspace(0, 1, 101))
        return ModelResult(
            score=float(score),
            threshold_low=self.metadata.threshold_low,
            threshold=self.metadata.threshold,
            threshold_high=self.metadata.threshold_high,
        )


def load_anomaly_model(directory: Path, *, allow_dummy: bool = False) -> AnomalyModel | None:
    """None, with the reason in the log, when there is no usable model. Rules then work alone."""
    try:
        metadata = ModelMetadata.model_validate_json((directory / "metadata.json").read_bytes())
        if metadata.dummy and not allow_dummy:
            logger.warning("Anomaly model not loaded: it is a dummy (see AI_ALLOW_DUMMY_MODEL)")
            return None
        if metadata.sklearn_version != sklearn.__version__:
            logger.error(
                "Anomaly model not loaded: trained with scikit-learn %s, running %s",
                metadata.sklearn_version,
                sklearn.__version__,
            )
            return None
        features = TypeAdapter(list[str]).validate_json((directory / "features.json").read_bytes())
        # A pickle can run code, so only files committed to this repo belong here.
        estimator = joblib.load(directory / "model.joblib")
        if estimator.n_features_in_ != len(features):
            raise ValueError(
                f"model expects {estimator.n_features_in_} inputs, features.json has {len(features)}"
            )
        model = AnomalyModel(estimator, features, metadata)
        model.score(dict.fromkeys(features, 0.0))
    except Exception:
        # Unpickling a broken file can raise almost anything, and none of it may stop triage.
        logger.exception("Anomaly model not loaded from %s", directory)
        return None
    logger.info("Anomaly model loaded from %s (dummy: %s)", directory, metadata.dummy)
    return model
