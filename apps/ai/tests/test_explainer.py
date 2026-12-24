from __future__ import annotations

from cyberledger_ai.explainer import explain_rules
from cyberledger_ai.mitre_kb import MitreRagRetriever
from cyberledger_ai.schemas import AnalyzeRequest


def _request(**rules: object) -> AnalyzeRequest:
    return AnalyzeRequest.model_validate(
        {
            "organization_id": "22222222-2222-4222-8222-222222222222",
            "attacker_ip": "203.0.113.45",
            "profile": {
                "organizationId": "22222222-2222-4222-8222-222222222222",
                "ip": "203.0.113.45",
                "firstSeenAt": "2026-12-03T18:00:00.000Z",
                "lastSeenAt": "2026-12-03T18:10:00.000Z",
                "totalEvents": 24,
            },
            "rules": {"risk_score": 90, "severity": "critical", "title": "Attack", **rules},
        }
    )


def test_keeps_the_techniques_the_rules_named_first() -> None:
    result = explain_rules(
        _request(
            signals=["account_compromise", "ssh_brute", "auth_failures"],
            findings=["logged in successfully 1 time(s) after 23 authentication failures"],
            mitre_techniques=["T1078", "T1110"],
        ),
        MitreRagRetriever(),
    )
    assert [entry.technique_id for entry in result.mitre_entries][:2] == ["T1078", "T1110"]
    assert result.remediation_steps[0].startswith("Block 203.0.113.45")
    assert any("rotate their credentials" in step for step in result.remediation_steps)
    assert "90/100 (critical): logged in successfully" in result.summary


def test_looks_up_techniques_from_signals_and_ignores_unknown_ones() -> None:
    result = explain_rules(
        _request(signals=["sqli", "web_exploit"], mitre_techniques=["T9999"]), MitreRagRetriever()
    )
    assert [entry.technique_id for entry in result.mitre_entries] == ["T1190"]


def test_explains_an_assessment_without_findings() -> None:
    result = explain_rules(_request(), MitreRagRetriever())
    assert result.mitre_entries == ()
    assert "24 correlated events observed" in result.summary
