from __future__ import annotations

import asyncio
import json

import httpx

from cyberledger_ai.config import AiServiceConfig
from cyberledger_ai.explainer import Explanation, explain_rules
from cyberledger_ai.mitre_kb import MitreRagRetriever
from cyberledger_ai.schemas import (
    AnalyzeRequest,
    IpProfileCounters,
    IpProfileSnapshot,
    RuleAssessment,
)
from cyberledger_ai.stage2_synthesizer import synthesize_stage2


def _make_high_risk_request() -> AnalyzeRequest:
    return AnalyzeRequest(
        organization_id="22222222-2222-4222-8222-222222222222",
        attacker_ip="203.0.113.45",
        profile=IpProfileSnapshot(
            organizationId="22222222-2222-4222-8222-222222222222",
            ip="203.0.113.45",
            firstSeenAt="2026-12-03T18:00:00.000Z",
            lastSeenAt="2026-12-03T18:10:00.000Z",
            totalEvents=24,
            counters=IpProfileCounters(firewallBlocks=12, http4xx=6, authFailures=6),
            layersTouched=["firewall", "nginx", "linux_auth"],
            targetedPorts=[22, 80, 443, 5432],
            targetedPaths=["/.env", "/api/login"],
            targetedUsernames=["root", "admin"],
            targetedHosts=["host-1"],
            timeline=[],
        ),
        rules=RuleAssessment(
            risk_score=100,
            severity="critical",
            title="Multi-layer attack progression from 203.0.113.45",
            signals=["firewall_blocks", "port_scan", "auth_failures", "dotfile_probe"],
            findings=["triggered 12 firewall blocks", "generated 6 authentication failures"],
            mitre_techniques=["T1595", "T1110"],
        ),
        events=[],
    )


def _explain(req: AnalyzeRequest) -> Explanation:
    return explain_rules(req, MitreRagRetriever())


def test_stage2_synthesizes_rag_storyline_without_llm_key() -> None:
    req = _make_high_risk_request()
    explanation = _explain(req)
    config = AiServiceConfig(llm_base_url=None, llm_api_key=None)

    result = asyncio.run(synthesize_stage2(config, req, explanation))
    assert result.analysis_source == "ai_stage2_rag"
    assert result.ai_storyline is not None
    assert "203.0.113.45" in result.ai_storyline
    assert "MITRE ATT&CK v15" in result.ai_storyline
    assert len(result.mitre_techniques) >= 2


def test_stage2_uses_openai_compatible_llm_when_configured() -> None:
    req = _make_high_risk_request()
    explanation = _explain(req)
    config = AiServiceConfig(
        llm_base_url="https://llm.example.test/v1",
        llm_api_key="test-llm-key",
        llm_model="gpt-4o-mini",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == httpx.URL("https://llm.example.test/v1/chat/completions")
        assert request.headers["authorization"] == "Bearer test-llm-key"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "title": "Coordinated Recon & SSH Brute Force from 203.0.113.45",
                                    "ai_storyline": "LLM-synthesized kill-chain narrative for 203.0.113.45.",
                                    "remediation_steps": [
                                        "Drop 203.0.113.45 via UFW across all edge hosts",
                                        "Rotate credentials for targeted admin accounts",
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await synthesize_stage2(config, req, explanation, http_client=client)
            assert result.analysis_source == "ai_stage2"
            assert result.title == "Coordinated Recon & SSH Brute Force from 203.0.113.45"
            assert result.ai_storyline == "LLM-synthesized kill-chain narrative for 203.0.113.45."
            assert len(result.remediation_steps) == 2

    asyncio.run(_run())


def test_stage2_does_not_call_the_llm_when_the_api_already_has_a_narrative() -> None:
    req = _make_high_risk_request().model_copy(update={"write_narrative": False})
    config = AiServiceConfig(llm_base_url="https://llm.example.test/v1", llm_api_key="test-llm-key")
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(503)

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await synthesize_stage2(config, req, _explain(req), http_client=client)
            assert result.analysis_source == "ai_stage2_rag"

    asyncio.run(_run())
    assert calls == []


def test_stage2_falls_back_to_rag_narrative_when_llm_fails() -> None:
    req = _make_high_risk_request()
    explanation = _explain(req)
    config = AiServiceConfig(
        llm_base_url="https://llm.example.test/v1",
        llm_api_key="test-llm-key",
    )

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="upstream unavailable")

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as client:
            result = await synthesize_stage2(config, req, explanation, http_client=client)
            assert result.analysis_source == "ai_stage2_rag"
            assert result.ai_storyline is not None
            assert "MITRE ATT&CK v15" in result.ai_storyline

    asyncio.run(_run())


def test_stage2_reports_rag_when_llm_omits_storyline() -> None:
    req = _make_high_risk_request()
    explanation = _explain(req)
    config = AiServiceConfig(
        llm_base_url="https://llm.example.test/v1",
        llm_api_key="test-llm-key",
    )

    def handler(_request: httpx.Request) -> httpx.Response:
        content = json.dumps({"title": "LLM title only", "ai_storyline": "   "})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await synthesize_stage2(config, req, explanation, http_client=client)
            assert result.analysis_source == "ai_stage2_rag"
            assert result.ai_storyline is not None
            assert "MITRE ATT&CK v15" in result.ai_storyline

    asyncio.run(_run())
