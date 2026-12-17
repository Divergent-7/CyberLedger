"""Stage-1 fast behavioral and payload feature scoring (<5ms per IP profile)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from .mitre_kb import MITRE_BY_ID, MitreRagRetriever, MitreTechniqueEntry
from .schemas import AnalyzeRequest, IncidentSeverity

SQLI_RE = re.compile(
    r"(\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|--\s*$|information_schema|sleep\(\d+\))",
    re.IGNORECASE,
)
RCE_RE = re.compile(
    r"(;\s*(cat|id|whoami|curl|wget|bash|sh)\b|\$\([^)]+\)|`[^`]+`|\|\s*(sh|bash)\b)",
    re.IGNORECASE,
)
TRAVERSAL_RE = re.compile(r"(\.\./|%2e%2e%2f|/etc/passwd|/etc/shadow|/proc/self)", re.IGNORECASE)
XSS_RE = re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)
DOTFILE_RE = re.compile(
    r"(/\.env\b|/\.git\b|/wp-login\.php|/wp-admin\b|/wp-config\.php|/phpmyadmin\b|/xmlrpc\.php)",
    re.IGNORECASE,
)

# A successful login after this many auth failures in the profile window implies compromise.
COMPROMISE_AUTH_FAILURE_THRESHOLD = 5
# Floor for a likely account compromise so it always lands in "critical" (>= 85).
COMPROMISE_MIN_RISK_SCORE = 90

DB_AND_ADMIN_PORTS = frozenset({22, 23, 3306, 5432, 6379, 27017, 3389, 5900, 9200})


@dataclass(frozen=True)
class Stage1Result:
    risk_score: int
    severity: IncidentSeverity
    title: str
    signals: tuple[str, ...]
    findings: tuple[str, ...]
    mitre_entries: tuple[MitreTechniqueEntry, ...]
    remediation_steps: tuple[str, ...]
    summary: str


def severity_from_risk_score(score: int) -> IncidentSeverity:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _expand_decoded_variants(raw: str) -> list[str]:
    variants = [raw]
    once = unquote_plus(raw)
    if once != raw:
        variants.append(once)
        twice = unquote_plus(once)
        if twice != once:
            variants.append(twice)
    return variants


def _collect_text_corpus(req: AnalyzeRequest) -> list[str]:
    raw_texts: list[str] = list(req.profile.targetedPaths)
    for event in req.events:
        if event.endpoint:
            raw_texts.append(event.endpoint)
        if event.raw_message:
            raw_texts.append(event.raw_message)
    for entry in req.profile.timeline:
        if entry.endpoint:
            raw_texts.append(entry.endpoint)
        if entry.summary:
            raw_texts.append(entry.summary)

    texts: list[str] = []
    for item in raw_texts:
        texts.extend(_expand_decoded_variants(item))
    return texts


def evaluate_stage1(
    req: AnalyzeRequest,
    retriever: MitreRagRetriever | None = None,
) -> Stage1Result:
    """Compute calibrated Stage-1 risk score, behavioral signals, and MITRE matches."""
    rag = retriever or MitreRagRetriever()
    profile = req.profile
    counters = profile.counters

    score = 0.0
    signals: list[str] = []
    findings: list[str] = []
    explicit_techniques: list[str] = []

    # 1. Perimeter firewall & port scan features
    if counters.firewallBlocks >= 25:
        score += 32
        signals.extend(["firewall_blocks", "port_scan"])
        findings.append(f"triggered {counters.firewallBlocks} firewall blocks")
    elif counters.firewallBlocks >= 10:
        score += 22
        signals.extend(["firewall_blocks", "port_scan"])
        findings.append(f"triggered {counters.firewallBlocks} firewall blocks")
    elif counters.firewallBlocks >= 3:
        score += 14
        signals.append("firewall_blocks")
        findings.append(f"triggered {counters.firewallBlocks} firewall blocks")

    port_count = len(profile.targetedPorts)
    sensitive_ports = [p for p in profile.targetedPorts if p in DB_AND_ADMIN_PORTS]
    if port_count >= 6:
        score += 24
        signals.extend(["multi_port", "port_scan", "service_discovery"])
        explicit_techniques.extend(["T1595", "T1046"])
        findings.append(f"probed {port_count} distinct ports")
    elif port_count >= 3:
        score += 15
        signals.extend(["port_scan", "service_discovery"])
        explicit_techniques.append("T1595")
        findings.append(f"scanned {port_count} ports")

    if len(sensitive_ports) >= 2:
        score += 10
        signals.append("database_port_probe")
        explicit_techniques.append("T1046")

    # 2. Authentication & credential brute-force features
    if counters.authFailures >= 15:
        score += 46
        signals.extend(["ssh_brute", "auth_failures"])
        explicit_techniques.append("T1110")
        findings.append(f"generated {counters.authFailures} authentication failures")
    elif counters.authFailures >= 5:
        score += 34
        signals.extend(["ssh_brute", "auth_failures"])
        explicit_techniques.append("T1110")
        findings.append(f"generated {counters.authFailures} authentication failures")
    elif counters.authFailures >= 3:
        score += 24
        signals.append("auth_failures")
        explicit_techniques.append("T1110")
        findings.append(f"generated {counters.authFailures} authentication failures")

    username_count = len(profile.targetedUsernames)
    if username_count >= 3:
        score += 14
        signals.extend(["username_spray", "credential_stuffing", "multiple_usernames"])
        explicit_techniques.append("T1110.004")
        findings.append(f"sprayed credentials across {username_count} usernames")
    elif username_count >= 2:
        score += 8
        signals.append("multiple_usernames")

    if any(u.lower() in {"root", "admin", "administrator"} for u in profile.targetedUsernames):
        score += 5
        signals.append("root_target")

    # 3. Payload exploit signatures (SQLi, RCE, LFI, XSS, dotfile probing)
    corpus = _collect_text_corpus(req)
    has_sqli = any(SQLI_RE.search(text) for text in corpus)
    has_rce = any(RCE_RE.search(text) for text in corpus)
    has_traversal = any(TRAVERSAL_RE.search(text) for text in corpus)
    has_xss = any(XSS_RE.search(text) for text in corpus)
    has_dotfile = any(DOTFILE_RE.search(text) for text in corpus)

    if has_sqli:
        score += 36
        signals.extend(["sqli", "web_exploit"])
        explicit_techniques.append("T1190")
        findings.append("sent SQL injection payload signatures")
    if has_rce:
        score += 42
        signals.extend(["rce", "command_injection", "web_exploit"])
        explicit_techniques.append("T1190")
        findings.append("attempted remote command injection")
    if has_traversal:
        score += 30
        signals.extend(["path_traversal", "sensitive_probe"])
        explicit_techniques.extend(["T1083", "T1190"])
        findings.append("attempted directory path traversal")
    if has_xss:
        score += 22
        signals.extend(["xss", "web_exploit"])
        explicit_techniques.append("T1190")
        findings.append("injected cross-site scripting patterns")
    if has_dotfile:
        score += 20
        signals.extend(["dotfile_probe", "sensitive_probe"])
        explicit_techniques.append("T1083")
        findings.append("probed sensitive dotfiles or admin panels")

    # 4. HTTP error burst, sudo/privilege escalation, and app error anomalies
    if counters.http4xx >= 20:
        score += 24
        signals.append("http_404_burst")
        findings.append(f"caused {counters.http4xx} HTTP 4xx errors")
    elif counters.http4xx >= 6:
        score += 14
        signals.append("http_404_burst")
        findings.append(f"caused {counters.http4xx} HTTP 4xx errors")

    if counters.http5xx >= 5:
        score += 24
        signals.append("http_5xx")
        findings.append(f"triggered {counters.http5xx} HTTP 5xx server faults")
    elif counters.http5xx >= 2:
        score += 14
        signals.append("http_5xx")

    if counters.appErrors >= 10:
        score += 22
        signals.append("app_errors")
        findings.append(f"caused {counters.appErrors} application errors")
    elif counters.appErrors >= 3:
        score += 12
        signals.append("app_errors")

    has_sudo_issue = any(
        (ev.action and "sudo" in ev.action.lower())
        or (ev.service_name and ev.service_name.lower() == "sudo")
        for ev in req.events
        if ev.outcome in {"failure", "denied"}
    )
    if has_sudo_issue:
        score += 28
        signals.extend(["sudo_failure", "privilege_escalation"])
        explicit_techniques.append("T1548")
        findings.append("triggered failed sudo privilege escalation attempts")

    if any(ev.status_code == 429 for ev in req.events) or profile.totalEvents >= 120:
        score += 14
        signals.extend(["high_velocity", "rate_limit_429"])
        findings.append(f"sustained high request velocity ({profile.totalEvents} events/1h)")

    if any(ev.severity_initial == "critical" for ev in req.events):
        score += 20
    elif any(ev.severity_initial == "high" for ev in req.events):
        score += 12

    # 5. Cross-layer kill-chain progression bonus
    layer_count = len(set(profile.layersTouched))
    if layer_count >= 4:
        score += 32
        findings.append("escalated across all 4 telemetry layers")
    elif layer_count == 3:
        score += 24
        findings.append(f"correlated across 3 layers ({', '.join(profile.layersTouched)})")
    elif layer_count == 2:
        score += 14

    # 6. Successful login after repeated failures: the brute force likely worked.
    likely_compromise = (
        counters.authSuccesses > 0 and counters.authFailures >= COMPROMISE_AUTH_FAILURE_THRESHOLD
    )
    if likely_compromise:
        score = max(score, COMPROMISE_MIN_RISK_SCORE)
        signals.extend(["account_compromise", "auth_success_after_failures"])
        explicit_techniques.insert(0, "T1078")
        findings.insert(
            0,
            f"logged in successfully {counters.authSuccesses} time(s) after "
            f"{counters.authFailures} authentication failures "
            "(likely compromised account; escalated to critical)",
        )

    risk_score = max(0, min(100, round(score)))
    severity = severity_from_risk_score(risk_score)

    # Merge explicit high-confidence MITRE techniques with RAG retrieval
    seen_ids: set[str] = set()
    mitre_entries: list[MitreTechniqueEntry] = []
    for tid in explicit_techniques:
        entry = MITRE_BY_ID.get(tid)
        if entry and entry.technique_id not in seen_ids:
            seen_ids.add(entry.technique_id)
            mitre_entries.append(entry)

    rag_hits = rag.retrieve(signals, context_text=" ".join(findings), top_k=4)
    for entry in rag_hits:
        if entry.technique_id not in seen_ids and len(mitre_entries) < 5:
            seen_ids.add(entry.technique_id)
            mitre_entries.append(entry)

    remediation_steps: list[str] = []
    if risk_score >= 40:
        remediation_steps.append(f"Block {req.attacker_ip} across monitored hosts via SOAR mitigation")
    for entry in mitre_entries:
        if entry.remediation not in remediation_steps:
            remediation_steps.append(entry.remediation)

    title = _build_title(
        req.attacker_ip,
        layers=profile.layersTouched,
        has_sqli=has_sqli,
        has_rce=has_rce,
        has_traversal=has_traversal,
        has_dotfile=has_dotfile,
        has_sudo_issue=has_sudo_issue,
        likely_compromise=likely_compromise,
        auth_failures=counters.authFailures,
        firewall_blocks=counters.firewallBlocks,
        port_count=port_count,
    )

    summary = (
        f"Stage-1 triage scored {req.attacker_ip} at {risk_score}/100 ({severity}): "
        + ("; ".join(findings) if findings else f"{profile.totalEvents} correlated events observed")
        + "."
    )

    return Stage1Result(
        risk_score=risk_score,
        severity=severity,
        title=title,
        signals=tuple(dict.fromkeys(signals)),
        findings=tuple(dict.fromkeys(findings)),
        mitre_entries=tuple(mitre_entries),
        remediation_steps=tuple(remediation_steps[:6]),
        summary=summary,
    )


def _build_title(
    attacker_ip: str,
    *,
    layers: list[str],
    has_sqli: bool,
    has_rce: bool,
    has_traversal: bool,
    has_dotfile: bool,
    has_sudo_issue: bool,
    likely_compromise: bool,
    auth_failures: int,
    firewall_blocks: int,
    port_count: int,
) -> str:
    if likely_compromise:
        return f"Likely account compromise: successful login after brute force from {attacker_ip}"
    if has_rce:
        return f"Remote command injection attempt from {attacker_ip}"
    if has_sqli and auth_failures >= 3:
        return f"SQL injection and brute-force kill chain from {attacker_ip}"
    if has_sqli:
        return f"SQL injection attack from {attacker_ip}"
    if has_sudo_issue:
        return f"Privilege escalation attempt from {attacker_ip}"
    if len(set(layers)) >= 2:
        return f"Multi-layer attack progression from {attacker_ip} ({' + '.join(layers[:3])})"
    if auth_failures >= 3:
        return f"Credential brute-force campaign from {attacker_ip}"
    if has_traversal or has_dotfile:
        return f"Sensitive file and path probing from {attacker_ip}"
    if firewall_blocks >= 3 or port_count >= 3:
        return f"Perimeter reconnaissance and port scanning from {attacker_ip}"
    return f"Suspicious telemetry activity from {attacker_ip}"
