from __future__ import annotations

from cyberledger_ai.schemas import AnalyzeEvent, AnalyzeRequest, IpProfileCounters, IpProfileSnapshot
from cyberledger_ai.stage1_scorer import evaluate_stage1


def _make_request(
    *,
    attacker_ip: str = "203.0.113.45",
    counters: IpProfileCounters | None = None,
    layers: list[str] | None = None,
    ports: list[int] | None = None,
    paths: list[str] | None = None,
    usernames: list[str] | None = None,
    total_events: int = 10,
    events: list[AnalyzeEvent] | None = None,
) -> AnalyzeRequest:
    return AnalyzeRequest(
        organization_id="22222222-2222-4222-8222-222222222222",
        attacker_ip=attacker_ip,
        profile=IpProfileSnapshot(
            organizationId="22222222-2222-4222-8222-222222222222",
            ip=attacker_ip,
            firstSeenAt="2026-12-03T18:00:00.000Z",
            lastSeenAt="2026-12-03T18:10:00.000Z",
            totalEvents=total_events,
            counters=counters or IpProfileCounters(),
            layersTouched=layers or ["nginx"],  # type: ignore[arg-type]
            targetedPorts=ports or [],
            targetedPaths=paths or [],
            targetedUsernames=usernames or [],
            targetedHosts=["host-1"],
            timeline=[],
        ),
        events=events or [],
    )


def test_stage1_scores_benign_traffic_low() -> None:
    req = _make_request(
        total_events=2,
        events=[
            AnalyzeEvent(
                timestamp="2026-12-03T18:10:00.000Z",
                source_layer="nginx",
                http_method="GET",
                endpoint="/api/products",
                status_code=200,
                outcome="success",
            )
        ],
    )
    res = evaluate_stage1(req)
    assert res.risk_score < 40
    assert res.severity == "low"


def test_stage1_detects_sqli_and_multi_layer_kill_chain() -> None:
    req = _make_request(
        counters=IpProfileCounters(firewallBlocks=12, http4xx=8, authFailures=7),
        layers=["firewall", "nginx", "linux_auth"],
        ports=[22, 80, 443, 5432],
        paths=["/.env", "/login?id=1 UNION SELECT password FROM users"],
        usernames=["root", "admin", "ubuntu"],
        total_events=27,
        events=[
            AnalyzeEvent(
                timestamp="2026-12-03T18:10:00.000Z",
                source_layer="nginx",
                http_method="POST",
                endpoint="/login",
                status_code=500,
                outcome="failure",
                raw_message="POST /login ' UNION SELECT username,password FROM users --",
            )
        ],
    )
    res = evaluate_stage1(req)
    assert res.risk_score >= 90
    assert res.severity == "critical"
    technique_ids = {entry.technique_id for entry in res.mitre_entries}
    assert {"T1190", "T1110", "T1595"}.issubset(technique_ids)
    assert any("Block 203.0.113.45" in step for step in res.remediation_steps)


def test_stage1_detects_rce_and_sudo_escalation() -> None:
    req = _make_request(
        counters=IpProfileCounters(authFailures=2, http5xx=2),
        layers=["nginx", "linux_auth"],
        events=[
            AnalyzeEvent(
                timestamp="2026-12-03T18:10:00.000Z",
                source_layer="nginx",
                endpoint="/api/export?file=a;whoami",
                status_code=500,
                outcome="failure",
            ),
            AnalyzeEvent(
                timestamp="2026-12-03T18:10:05.000Z",
                source_layer="linux_auth",
                service_name="sudo",
                action="sudo_exec",
                outcome="denied",
            ),
        ],
    )
    res = evaluate_stage1(req)
    assert res.risk_score >= 85
    assert "command injection" in res.title.lower()
    technique_ids = {entry.technique_id for entry in res.mitre_entries}
    assert "T1190" in technique_ids
    assert "T1548" in technique_ids


def test_stage1_url_decodes_single_and_double_encoded_attack_payloads() -> None:
    req = _make_request(
        counters=IpProfileCounters(http4xx=4, http5xx=2),
        layers=["nginx"],
        paths=["/login?u=1%20UNION%20SELECT%20password", "/files/%252e%252e%252fetc/passwd"],
        events=[
            AnalyzeEvent(
                timestamp="2026-12-03T18:10:00.000Z",
                source_layer="nginx",
                http_method="POST",
                endpoint="/api/export?file=a%3Bwhoami",
                status_code=500,
                outcome="failure",
            )
        ],
    )
    res = evaluate_stage1(req)
    assert res.risk_score >= 90
    technique_ids = {entry.technique_id for entry in res.mitre_entries}
    assert "T1190" in technique_ids
    assert "T1083" in technique_ids
    assert any("SQL injection" in f for f in res.findings)
    assert any("command injection" in f for f in res.findings)
    assert any("path traversal" in f for f in res.findings)


def test_stage1_detects_sqlmap_encoded_paths_and_tolerates_malformed_escapes() -> None:
    sqlmap_paths = [
        "/vulnerabilities/sqli/?id=1%27%20UNION%20ALL%20SELECT%20NULL%2CNULL--%20-&Submit=Submit",
        "/item.php?id=-4521+UNION+ALL+SELECT+NULL%2CNULL--+-",
        "/item.php?id=1%2520UNION%2520SELECT%25201",
        "/item.php?id=1%27%20UNION%20SELECT%201--%ZZ",
    ]
    for path in sqlmap_paths:
        res = evaluate_stage1(_make_request(paths=[path]))
        assert any("SQL injection" in f for f in res.findings), path

    benign = evaluate_stage1(_make_request(paths=["/static/100%.png", "%", "/a?b=%E0%A4%A"]))
    assert not any("SQL injection" in f for f in benign.findings)


def test_stage1_escalates_successful_login_after_brute_force_to_critical() -> None:
    # Lab scenario: 23 failed SSH logins, then "Accepted password for testuser".
    req = _make_request(
        counters=IpProfileCounters(authFailures=23, authSuccesses=1),
        layers=["linux_auth"],
        ports=[22],
        usernames=["testuser"],
        total_events=24,
    )
    res = evaluate_stage1(req)
    assert res.severity == "critical"
    assert res.risk_score >= 90
    assert res.mitre_entries[0].technique_id == "T1078"
    assert "likely compromised account" in res.findings[0]
    assert res.title.startswith("Likely account compromise")
    assert any("rotate their credentials" in step for step in res.remediation_steps)


def test_stage1_compromise_rule_needs_five_failures_and_a_success() -> None:
    below = evaluate_stage1(
        _make_request(counters=IpProfileCounters(authFailures=4, authSuccesses=1), layers=["linux_auth"])
    )
    assert below.severity != "critical"
    assert "T1078" not in [entry.technique_id for entry in below.mitre_entries]

    no_success = evaluate_stage1(
        _make_request(counters=IpProfileCounters(authFailures=23), layers=["linux_auth"])
    )
    assert no_success.severity != "critical"
    assert "T1078" not in [entry.technique_id for entry in no_success.mitre_entries]
