"""Runtime configuration for the CyberLedger AI triage FastAPI service."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AiServiceConfig:
    internal_token: str | None = None
    stage2_threshold: int = 75
    llm_base_url: str | None = None
    llm_api_key: str | None = None
    llm_model: str = "gpt-4o-mini"
    llm_timeout_s: float = 3.0

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_base_url and self.llm_api_key)

    @classmethod
    def from_env(cls) -> AiServiceConfig:
        raw_token = os.environ.get("AI_INTERNAL_TOKEN", "").strip()
        raw_threshold = os.environ.get("AI_STAGE2_THRESHOLD", "75").strip()
        try:
            threshold = max(1, min(100, int(raw_threshold)))
        except ValueError:
            threshold = 75

        raw_llm_url = os.environ.get("AI_LLM_BASE_URL", "").strip().rstrip("/")
        raw_llm_key = os.environ.get("AI_LLM_API_KEY", "").strip()
        raw_llm_model = os.environ.get("AI_LLM_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"

        raw_timeout = os.environ.get("AI_LLM_TIMEOUT_S", "3.0").strip()
        try:
            llm_timeout_s = max(0.5, min(4.5, float(raw_timeout)))
        except ValueError:
            llm_timeout_s = 3.0

        return cls(
            internal_token=raw_token or None,
            stage2_threshold=threshold,
            llm_base_url=raw_llm_url or None,
            llm_api_key=raw_llm_key or None,
            llm_model=raw_llm_model,
            llm_timeout_s=llm_timeout_s,
        )
