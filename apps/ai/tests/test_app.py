from __future__ import annotations

from fastapi.testclient import TestClient

from cyberledger_ai.app import create_app
from cyberledger_ai.config import AiServiceConfig


def _sample_payload(auth_failures: int = 12, firewall_blocks: int = 10) -> dict[str, object]:
    return {
        "organization_id": "22222222-2222-4222-8222-222222222222",
        "attacker_ip": "203.0.113.45",
        "profile": {
            "organizationId": "22222222-2222-4222-8222-222222222222",
            "ip": "203.0.113.45",
            "firstSeenAt": "2026-12-03T18:00:00.000Z",
            "lastSeenAt": "2026-12-03T18:10:00.000Z",
            "totalEvents": auth_failures + firewall_blocks,
            "counters": {
                "firewallBlocks": firewall_blocks,
                "http4xx": 0,
                "http5xx": 0,
                "authFailures": auth_failures,
                "appErrors": 0,
            },
            "layersTouched": ["firewall", "linux_auth"] if firewall_blocks else ["linux_auth"],
            "targetedPorts": [22, 80, 443] if firewall_blocks else [22],
            "targetedPaths": [],
            "targetedUsernames": ["root", "admin"] if auth_failures else [],
            "targetedHosts": ["host-1"],
            "timeline": [],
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
    assert body["risk_score"] >= 75
    assert "T1110" in body["mitre_techniques"]


def test_analyze_returns_stage1_below_threshold_and_stage2_at_or_above() -> None:
    app = create_app(AiServiceConfig(internal_token=None, stage2_threshold=75))
    client = TestClient(app)

    # Low/medium risk stays in Stage-1 without Stage-2 synthesis
    stage1_resp = client.post(
        "/ai/v1/analyze",
        json=_sample_payload(auth_failures=3, firewall_blocks=0),
    )
    assert stage1_resp.status_code == 200
    s1 = stage1_resp.json()
    assert s1["analysis_source"] == "ai_stage1"
    assert s1["risk_score"] < 75

    # High/critical multi-layer threat triggers Stage-2 MITRE RAG
    stage2_resp = client.post(
        "/ai/v1/analyze",
        json=_sample_payload(auth_failures=10, firewall_blocks=15),
    )
    assert stage2_resp.status_code == 200
    s2 = stage2_resp.json()
    assert s2["analysis_source"] == "ai_stage2_rag"
    assert s2["risk_score"] >= 75
    assert s2["ai_storyline"] is not None
    assert len(s2["mitre_tactics"]) >= 1
    assert len(s2["remediation_steps"]) >= 1
