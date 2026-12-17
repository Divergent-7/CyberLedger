"""Curated MITRE ATT&CK v15 knowledge base and lightweight RAG retriever."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable

TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}")


@dataclass(frozen=True)
class MitreTechniqueEntry:
    technique_id: str
    tactic_id: str
    tactic_name: str
    name: str
    summary: str
    signals: tuple[str, ...]
    remediation: str


MITRE_KB: tuple[MitreTechniqueEntry, ...] = (
    MitreTechniqueEntry(
        technique_id="T1595",
        tactic_id="TA0043",
        tactic_name="Reconnaissance",
        name="Active Scanning",
        summary="Adversary probes external perimeter ports or services to discover exposed attack surface.",
        signals=("port_scan", "firewall_blocks", "syn_scan", "recon", "ufw"),
        remediation="Verify host firewall default-deny ingress policy and close unneeded public ports.",
    ),
    MitreTechniqueEntry(
        technique_id="T1046",
        tactic_id="TA0007",
        tactic_name="Discovery",
        name="Network Service Discovery",
        summary="Rapid enumeration across multiple TCP/UDP service ports (SSH, HTTP, database ports).",
        signals=("multi_port", "port_scan", "service_discovery", "database_port_probe"),
        remediation="Restrict administrative and database ports (22, 3306, 5432, 6379) to private VPN/allowlisted CIDRs.",
    ),
    MitreTechniqueEntry(
        technique_id="T1110",
        tactic_id="TA0006",
        tactic_name="Credential Access",
        name="Brute Force",
        summary="Repeated authentication failures attempting to guess valid SSH or application credentials.",
        signals=("ssh_brute", "auth_failures", "failed_password", "invalid_user", "login_failures"),
        remediation="Enforce SSH key-only authentication, disable root password login, and require MFA on web logins.",
    ),
    MitreTechniqueEntry(
        technique_id="T1110.004",
        tactic_id="TA0006",
        tactic_name="Credential Access",
        name="Credential Stuffing",
        summary="Automated login attempts sprayed across multiple usernames or accounts from one source IP.",
        signals=("username_spray", "credential_stuffing", "multiple_usernames", "login_401"),
        remediation="Enable per-IP and per-account rate limiting on authentication endpoints and audit targeted accounts.",
    ),
    MitreTechniqueEntry(
        technique_id="T1078",
        tactic_id="TA0001",
        tactic_name="Initial Access",
        name="Valid Accounts",
        summary="Successful login with valid credentials, e.g. right after a brute-force run from the same source IP.",
        signals=("account_compromise", "auth_success_after_failures"),
        remediation="Terminate active sessions for the affected accounts, rotate their credentials, and review post-login activity.",
    ),
    MitreTechniqueEntry(
        technique_id="T1190",
        tactic_id="TA0001",
        tactic_name="Initial Access",
        name="Exploit Public-Facing Application",
        summary="Injection or exploitation payload targeting web routes (SQLi, RCE, XSS, or vulnerable admin panels).",
        signals=("sqli", "rce", "xss", "command_injection", "web_exploit", "http_5xx", "sensitive_probe"),
        remediation="Patch affected web endpoints, verify parameterized queries/input validation, and inspect recent HTTP 5xx traces.",
    ),
    MitreTechniqueEntry(
        technique_id="T1083",
        tactic_id="TA0007",
        tactic_name="Discovery",
        name="File and Directory Discovery",
        summary="Automated enumeration of hidden dotfiles, backups, config files, or path traversal targets (/.env, /.git, /etc/passwd).",
        signals=("dotfile_probe", "path_traversal", "sensitive_probe", "http_404_burst"),
        remediation="Configure Nginx to explicitly deny dotfiles and backup extensions and ensure secrets are not stored under webroot.",
    ),
    MitreTechniqueEntry(
        technique_id="T1548",
        tactic_id="TA0004",
        tactic_name="Privilege Escalation",
        name="Abuse Elevation Control Mechanism",
        summary="Unauthorized or suspicious sudo/PAM privilege escalation activity observed on host auth logs.",
        signals=("sudo_failure", "privilege_escalation", "pam_failure", "root_target"),
        remediation="Audit /etc/sudoers permissions and verify no compromised interactive shell session remains active.",
    ),
    MitreTechniqueEntry(
        technique_id="T1498",
        tactic_id="TA0040",
        tactic_name="Impact",
        name="Network Denial of Service",
        summary="Sustained high-velocity request or packet flood degrading application or edge availability.",
        signals=("high_velocity", "rate_limit_429", "http_5xx", "app_errors"),
        remediation="Apply edge rate limits and temporary firewall drop rules to absorb automated flood traffic.",
    ),
)

MITRE_BY_ID: dict[str, MitreTechniqueEntry] = {entry.technique_id: entry for entry in MITRE_KB}


def _tokenize(text: str) -> set[str]:
    return set(TOKEN_RE.findall(text.lower()))


class MitreRagRetriever:
    """Deterministic lexical/IDF retriever over the MITRE ATT&CK v15 knowledge base."""

    def __init__(self, entries: tuple[MitreTechniqueEntry, ...] = MITRE_KB) -> None:
        self._entries = entries
        self._doc_tokens: list[tuple[MitreTechniqueEntry, set[str]]] = []
        doc_freq: dict[str, int] = {}

        for entry in entries:
            tokens = _tokenize(
                " ".join(
                    [
                        entry.technique_id,
                        entry.tactic_id,
                        entry.tactic_name,
                        entry.name,
                        entry.summary,
                        *entry.signals,
                    ]
                )
            )
            self._doc_tokens.append((entry, tokens))
            for tok in tokens:
                doc_freq[tok] = doc_freq.get(tok, 0) + 1

        total_docs = max(1, len(entries))
        self._idf: dict[str, float] = {
            tok: math.log((total_docs + 1) / (df + 1)) + 1.0 for tok, df in doc_freq.items()
        }

    def retrieve(
        self,
        signals: Iterable[str],
        *,
        context_text: str = "",
        top_k: int = 4,
    ) -> list[MitreTechniqueEntry]:
        signal_set = {s.strip().lower() for s in signals if s.strip()}
        query_tokens = _tokenize(context_text) | signal_set
        if not query_tokens:
            return []

        scored: list[tuple[float, MitreTechniqueEntry]] = []
        for entry, doc_tokens in self._doc_tokens:
            direct_hits = len(signal_set.intersection(entry.signals))
            overlap = query_tokens.intersection(doc_tokens)
            lexical_score = sum(self._idf.get(tok, 1.0) for tok in overlap)
            total_score = direct_hits * 4.0 + lexical_score
            if direct_hits > 0 or lexical_score >= 2.5:
                scored.append((total_score, entry))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [entry for _, entry in scored[:top_k]]
