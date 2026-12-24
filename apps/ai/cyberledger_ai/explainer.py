"""Explains a rule assessment: MITRE ATT&CK lookup, remediation steps and a short summary.

Nothing here scores. The API's TypeScript rules own the risk score, severity and signals.
"""

from __future__ import annotations

from dataclasses import dataclass

from .mitre_kb import MITRE_BY_ID, MitreRagRetriever, MitreTechniqueEntry
from .schemas import AnalyzeRequest

MAX_MITRE_ENTRIES = 5
MAX_REMEDIATION_STEPS = 6


@dataclass(frozen=True)
class Explanation:
    mitre_entries: tuple[MitreTechniqueEntry, ...]
    remediation_steps: tuple[str, ...]
    summary: str


def explain_rules(req: AnalyzeRequest, retriever: MitreRagRetriever) -> Explanation:
    rules = req.rules

    # The techniques the rules named come first, then what the signals retrieve.
    entries = {tid: MITRE_BY_ID[tid] for tid in rules.mitre_techniques if tid in MITRE_BY_ID}
    for entry in retriever.retrieve(rules.signals, context_text=" ".join(rules.findings), top_k=4):
        if len(entries) < MAX_MITRE_ENTRIES:
            entries.setdefault(entry.technique_id, entry)

    remediation = [
        f"Block {req.attacker_ip} across monitored hosts via SOAR mitigation",
        *dict.fromkeys(entry.remediation for entry in entries.values()),
    ]
    findings = "; ".join(rules.findings) or f"{req.profile.totalEvents} correlated events observed"
    return Explanation(
        mitre_entries=tuple(entries.values()),
        remediation_steps=tuple(remediation[:MAX_REMEDIATION_STEPS]),
        summary=(
            f"Detection rules scored {req.attacker_ip} at "
            f"{rules.risk_score}/100 ({rules.severity}): {findings}."
        ),
    )
