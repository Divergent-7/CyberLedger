"""Pydantic schemas matching CyberLedger's POST /ai/v1/analyze inter-track contract."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

LogSourceLayer = Literal["firewall", "nginx", "custom_app", "linux_auth"]
IncidentSeverity = Literal["low", "medium", "high", "critical"]
# "ai_stage1" is the short summary below the Stage-2 threshold. "ai_stage2" means the LLM wrote the storyline; "ai_stage2_rag" means Stage-2 fell back to
# the MITRE RAG template because no LLM is configured or the LLM call failed.
AnalysisSource = Literal["ai_stage1", "ai_stage2_rag", "ai_stage2", "heuristic_fallback"]


class IpProfileCounters(BaseModel):
    model_config = ConfigDict(extra="ignore")

    firewallBlocks: int = 0
    http4xx: int = 0
    http5xx: int = 0
    authFailures: int = 0
    authSuccesses: int = 0
    appErrors: int = 0


class TimelineDigestEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str
    layer: LogSourceLayer
    serviceName: str | None = None
    action: str | None = None
    outcome: str | None = None
    statusCode: int | None = None
    dstPort: int | None = None
    endpoint: str | None = None
    summary: str = ""


class IpProfileSnapshot(BaseModel):
    model_config = ConfigDict(extra="ignore")

    organizationId: str
    ip: str
    firstSeenAt: str
    lastSeenAt: str
    totalEvents: int = 0
    counters: IpProfileCounters = Field(default_factory=IpProfileCounters)
    layersTouched: list[LogSourceLayer] = Field(default_factory=list)
    targetedPorts: list[int] = Field(default_factory=list)
    targetedPaths: list[str] = Field(default_factory=list)
    targetedUsernames: list[str] = Field(default_factory=list)
    targetedHosts: list[str] = Field(default_factory=list)
    timeline: list[TimelineDigestEntry] = Field(default_factory=list)


class AnalyzeEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str
    source_layer: LogSourceLayer
    service_name: str | None = None
    dst_port: int | None = None
    username: str | None = None
    http_method: str | None = None
    endpoint: str | None = None
    status_code: int | None = None
    action: str | None = None
    outcome: str | None = None
    severity_initial: str | None = None
    raw_message: str | None = None


class RuleAssessment(BaseModel):
    """What the API's TypeScript rules decided. This service explains it and never rescores."""

    model_config = ConfigDict(extra="ignore")

    risk_score: int = Field(ge=0, le=100)
    severity: IncidentSeverity
    title: str = Field(min_length=1, max_length=240)
    signals: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    organization_id: str = Field(min_length=1)
    attacker_ip: str = Field(min_length=1, max_length=64)
    profile: IpProfileSnapshot
    rules: RuleAssessment
    # From the API's `buildFeatureRow`, the same code `lab export` trains on.
    features: dict[str, float] | None = None
    # False when the incident already has an LLM storyline that is still up to date.
    write_narrative: bool = True
    events: list[AnalyzeEvent] = Field(default_factory=list, max_length=200)


class ModelResult(BaseModel):
    """The anomaly model's score and the cut-offs the API's score formula needs."""

    score: float = Field(ge=0, le=1)
    threshold_low: float | None = Field(default=None, ge=0, le=1)
    threshold: float = Field(ge=0, le=1)
    threshold_high: float = Field(ge=0, le=1)


class AnalyzeResponse(BaseModel):
    title: str = Field(min_length=1, max_length=240)
    mitre_tactics: list[str] = Field(default_factory=list, max_length=20)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=30)
    ai_storyline: str | None = Field(default=None, max_length=8_000)
    remediation_steps: list[str] = Field(default_factory=list, max_length=20)
    analysis_source: AnalysisSource
    model: ModelResult | None = None


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: str = "cyberledger-ai"
    version: str
    stage2_threshold: int
    llm_enabled: bool
    anomaly_model_loaded: bool
