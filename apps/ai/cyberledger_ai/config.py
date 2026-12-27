"""Runtime configuration for the CyberLedger AI triage FastAPI service."""

from __future__ import annotations

from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class AiServiceConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AI_",
        extra="ignore",
        frozen=True,
    )

    internal_token: str | None = None
    stage2_threshold: int = 75
    llm_base_url: str | None = None
    llm_api_key: str | None = None
    llm_model: str = "gpt-4o-mini"
    llm_timeout_s: float = 3.0
    anomaly_model_dir: Path = Path(__file__).resolve().parents[1] / "model"
    outlier_model_dir: Path = Path(__file__).resolve().parents[1] / "model" / "outlier"
    allow_dummy_model: bool = False

    @field_validator("internal_token", "llm_api_key", mode="before")
    @classmethod
    def _normalize_optional_secret(cls, value: object) -> str | None:
        if value is None:
            return None
        cleaned = str(value).strip()
        return cleaned or None

    @field_validator("llm_base_url", mode="before")
    @classmethod
    def _normalize_url(cls, value: object) -> str | None:
        if value is None:
            return None
        cleaned = str(value).strip().rstrip("/")
        return cleaned or None

    @field_validator("llm_model", mode="before")
    @classmethod
    def _normalize_model(cls, value: object) -> str:
        cleaned = str(value or "").strip()
        return cleaned or "gpt-4o-mini"

    @field_validator("stage2_threshold", mode="before")
    @classmethod
    def _clamp_threshold(cls, value: object) -> int:
        try:
            parsed = int(str(value).strip())
        except (TypeError, ValueError):
            return 75
        return max(1, min(100, parsed))

    @field_validator("llm_timeout_s", mode="before")
    @classmethod
    def _clamp_timeout(cls, value: object) -> float:
        try:
            parsed = float(str(value).strip())
        except (TypeError, ValueError):
            return 3.0
        return max(0.5, min(4.5, parsed))

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_base_url and self.llm_api_key)

    @classmethod
    def from_env(cls) -> AiServiceConfig:
        return cls()
