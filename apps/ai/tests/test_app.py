from __future__ import annotations

from fastapi.testclient import TestClient

from cyberledger_ai.app import create_app
from cyberledger_ai.config import AiServiceConfig


def _sample_payload(risk_score: int = 90) -> dict[str, object]:
    return {
        "organization_id": "22222222-2222-4222-8222-222222222222",
        "attacker_ip": "203.0.113.45",
        "profile": {
            "organizationId": "22222222-2222-4222-8222-222222222222",
            "ip": "203.0.113.45",
            "firstSeenAt": "2026-12-03T18:00:00.000Z",
            "lastSeenAt": "2026-12-03T18:10:00.000Z",
            "totalEvents": 22,
            "counters": {
                "firewallBlocks": 10,
                "http4xx": 0,
                "http5xx": 0,
                "authFailures": 12,
                "appErrors": 0,
            },
            "layersTouched": ["firewall", "linux_auth"],
            "targetedPorts": [22, 80, 443],
            "targetedPaths": [],
            "targetedUsernames": ["root", "admin"],
            "targetedHosts": ["host-1"],
            "timeline": [],
        },
        "rules": {
            "risk_score": risk_score,
            "severity": "critical" if risk_score >= 85 else "medium",
            "title": "Credential brute-force campaign from 203.0.113.45",
            "signals": ["auth_failures", "ssh_brute"],
            "findings": ["generated 12 authentication failures"],
            "mitre_techniques": ["T1110"],
        },
        "events": [],
    }


def test_health_endpoint_is_unauthenticated() -> None:
    app = create_app(AiServiceConfig(internal_token="secret-token", stage2_threshold=75))
    client = TestClient(app)

    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "cyberledger-ai"
    assert body["stage2_threshold"] == 75
    assert body["llm_enabled"] is False


def test_analyze_enforces_bearer_token_when_configured() -> None:
    app = create_app(AiServiceConfig(internal_token="top-secret-token"))
    client = TestClient(app)

    missing = client.post("/ai/v1/analyze", json=_sample_payload())
    assert missing.status_code == 401

    wrong = client.post(
        "/ai/v1/analyze",
        json=_sample_payload(),
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert wrong.status_code == 401

    ok = client.post(
        "/ai/v1/analyze",
        json=_sample_payload(),
        headers={"Authorization": "Bearer top-secret-token"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["analysis_source"] == "ai_stage2_rag"
    assert "T1110" in body["mitre_techniques"]


def test_analyze_returns_stage1_below_threshold_and_stage2_at_or_above() -> None:
    app = create_app(AiServiceConfig(internal_token=None, stage2_threshold=75))
    client = TestClient(app)

    # Below the threshold: a short summary without Stage-2 synthesis
    stage1_resp = client.post(
        "/ai/v1/analyze",
        json=_sample_payload(risk_score=74),
    )
    assert stage1_resp.status_code == 200
    s1 = stage1_resp.json()
    assert s1["analysis_source"] == "ai_stage1"
    assert s1["title"] == "Credential brute-force campaign from 203.0.113.45"
    assert "74/100 (medium): generated 12 authentication failures" in s1["ai_storyline"]

    # At the threshold: Stage-2 MITRE RAG
    stage2_resp = client.post(
        "/ai/v1/analyze",
        json=_sample_payload(risk_score=75),
    )
    assert stage2_resp.status_code == 200
    s2 = stage2_resp.json()
    assert s2["analysis_source"] == "ai_stage2_rag"
    assert "risk score 75/100" in s2["ai_storyline"]
    assert s2["ai_storyline"] is not None
    assert len(s2["mitre_tactics"]) >= 1
    assert len(s2["remediation_steps"]) >= 1


def test_analyze_never_returns_a_score_and_requires_the_rules() -> None:
    client = TestClient(create_app(AiServiceConfig(internal_token=None)))

    body = client.post("/ai/v1/analyze", json=_sample_payload()).json()
    assert "risk_score" not in body
    assert "severity" not in body

    without_rules = _sample_payload()
    del without_rules["rules"]
    assert client.post("/ai/v1/analyze", json=without_rules).status_code == 422
