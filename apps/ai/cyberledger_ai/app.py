"""FastAPI application exposing GET /health and POST /ai/v1/analyze."""

from __future__ import annotations

import logging
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException, status

from . import __version__
from .anomaly_model import load_anomaly_model
from .config import AiServiceConfig
from .explainer import explain_rules
from .mitre_kb import MitreRagRetriever
from .schemas import AnalyzeRequest, AnalyzeResponse, HealthResponse
from .stage2_synthesizer import synthesize_stage2

logger = logging.getLogger(__name__)


def create_app(config: AiServiceConfig | None = None) -> FastAPI:
    resolved_config = config or AiServiceConfig.from_env()
    retriever = MitreRagRetriever()
    anomaly_model = load_anomaly_model(
        resolved_config.anomaly_model_dir, allow_dummy=resolved_config.allow_dummy_model
    )
    outlier_model = load_anomaly_model(
        resolved_config.outlier_model_dir, allow_dummy=resolved_config.allow_dummy_model
    )

    if not resolved_config.internal_token:
        logger.warning(
            "AI_INTERNAL_TOKEN is not set; POST /ai/v1/analyze is accepting unauthenticated local requests"
        )

    application = FastAPI(
        title="CyberLedger AI Triage Service",
        version=__version__,
        docs_url="/docs",
        redoc_url=None,
    )

    def verify_internal_token(authorization: str | None = Header(default=None)) -> None:
        expected = resolved_config.internal_token
        if not expected:
            return
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer token",
            )
        provided = authorization[7:].strip()
        if not secrets.compare_digest(provided, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Bearer token",
            )

    @application.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="cyberledger-ai",
            version=__version__,
            stage2_threshold=resolved_config.stage2_threshold,
            llm_enabled=resolved_config.llm_enabled,
            anomaly_model_loaded=anomaly_model is not None,
            outlier_model_loaded=outlier_model is not None,
        )

    @application.post(
        "/ai/v1/analyze",
        response_model=AnalyzeResponse,
        dependencies=[Depends(verify_internal_token)],
    )
    async def analyze(payload: AnalyzeRequest) -> AnalyzeResponse:
        response = await explain(payload)
        if payload.features is not None:
            if anomaly_model is not None:
                response.model = anomaly_model.score(payload.features)
            if outlier_model is not None:
                response.outlier = outlier_model.score(payload.features)
        return response

    async def explain(payload: AnalyzeRequest) -> AnalyzeResponse:
        explanation = explain_rules(payload, retriever)

        if payload.rules.risk_score >= resolved_config.stage2_threshold:
            return await synthesize_stage2(resolved_config, payload, explanation)

        tactics = list(dict.fromkeys(entry.tactic_id for entry in explanation.mitre_entries))
        techniques = list(dict.fromkeys(entry.technique_id for entry in explanation.mitre_entries))
        return AnalyzeResponse(
            title=payload.rules.title,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            ai_storyline=explanation.summary,
            remediation_steps=list(explanation.remediation_steps),
            analysis_source="ai_stage1",
        )

    return application


app = create_app()
