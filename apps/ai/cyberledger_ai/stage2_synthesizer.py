"""Stage-2 MITRE ATT&CK RAG + optional OpenAI-compatible LLM storyline synthesizer."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .config import AiServiceConfig
from .explainer import Explanation
from .schemas import AnalyzeRequest, AnalyzeResponse

logger = logging.getLogger(__name__)


def build_rag_storyline(req: AnalyzeRequest, explanation: Explanation) -> str:
    """Compose a concise, analyst-ready incident narrative grounded in retrieved MITRE ATT&CK entries."""
    profile = req.profile
    layers_label = ", ".join(profile.layersTouched) if profile.layersTouched else "monitored telemetry"
    findings_text = (
        "; ".join(req.rules.findings)
        if req.rules.findings
        else f"generated {profile.totalEvents} correlated events"
    )

    parts: list[str] = [
        f"Source {req.attacker_ip} escalated to risk score {req.rules.risk_score}/100 ({req.rules.severity}) "
        f"across {layers_label} ({profile.totalEvents} correlated events in the rolling 1h window): {findings_text}."
    ]

    details: list[str] = []
    if profile.targetedPorts:
        ports_str = ", ".join(str(p) for p in profile.targetedPorts[:8])
        details.append(f"targeted ports [{ports_str}]")
    if profile.targetedPaths:
        paths_str = ", ".join(profile.targetedPaths[:5])
        details.append(f"probed endpoints [{paths_str}]")
    if profile.targetedUsernames:
        users_str = ", ".join(profile.targetedUsernames[:5])
        details.append(f"attempted accounts [{users_str}]")
    if details:
        parts.append("Observed indicators: " + "; ".join(details) + ".")

    if explanation.mitre_entries:
        mitre_summary = ", ".join(
            f"{entry.technique_id} ({entry.name} / {entry.tactic_name})"
            for entry in explanation.mitre_entries[:4]
        )
        parts.append(f"Mapped to MITRE ATT&CK v15: {mitre_summary}.")

    return " ".join(parts)


async def _call_openai_compatible_llm(
    config: AiServiceConfig,
    req: AnalyzeRequest,
    explanation: Explanation,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any] | None:
    if not config.llm_base_url or not config.llm_api_key:
        return None

    mitre_context = [
        {
            "technique_id": entry.technique_id,
            "tactic_id": entry.tactic_id,
            "name": entry.name,
            "summary": entry.summary,
            "remediation": entry.remediation,
        }
        for entry in explanation.mitre_entries
    ]

    prompt_payload = {
        "attacker_ip": req.attacker_ip,
        "risk_score": req.rules.risk_score,
        "severity": req.rules.severity,
        "layers_touched": req.profile.layersTouched,
        "counters": req.profile.counters.model_dump(),
        "targeted_ports": req.profile.targetedPorts[:10],
        "targeted_paths": req.profile.targetedPaths[:10],
        "targeted_usernames": req.profile.targetedUsernames[:10],
        "findings": req.rules.findings,
        "mitre_rag_context": mitre_context,
        "recent_events": [ev.model_dump() for ev in req.events[-12:]],
    }

    body = {
        "model": config.llm_model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a senior SOC threat analyst for CyberLedger SIEM/SOAR. "
                    "Given correlated attacker telemetry and retrieved MITRE ATT&CK context, "
                    "return a JSON object with keys: "
                    '"title" (string <= 140 chars), '
                    '"ai_storyline" (concise 2-4 sentence technical kill-chain narrative), '
                    '"remediation_steps" (array of 2-5 concrete operator actions).'
                ),
            },
            {"role": "user", "content": json.dumps(prompt_payload)},
        ],
    }

    url = f"{config.llm_base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {config.llm_api_key}",
        "Content-Type": "application/json",
    }

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=config.llm_timeout_s)
    try:
        resp = await client.post(url, headers=headers, json=body, timeout=config.llm_timeout_s)
        if resp.status_code != 200:
            logger.warning("Stage-2 LLM endpoint returned HTTP %s; using RAG fallback", resp.status_code)
            return None
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            return None
        return parsed
    except Exception as exc:
        logger.warning("Stage-2 LLM call failed (%s); falling back to RAG narrative", exc)
        return None
    finally:
        if owns_client:
            await client.aclose()


async def synthesize_stage2(
    config: AiServiceConfig,
    req: AnalyzeRequest,
    explanation: Explanation,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> AnalyzeResponse:
    """Produce a Stage-2 MITRE RAG (+ optional LLM) ThreatAssessment."""
    tactics = list(dict.fromkeys(entry.tactic_id for entry in explanation.mitre_entries))
    techniques = list(dict.fromkeys(entry.technique_id for entry in explanation.mitre_entries))
    title = req.rules.title
    storyline = build_rag_storyline(req, explanation)
    remediation_steps = list(explanation.remediation_steps)
    llm_wrote_storyline = False

    if config.llm_enabled and req.write_narrative:
        llm_result = await _call_openai_compatible_llm(config, req, explanation, http_client=http_client)
        if llm_result is not None:
            raw_title = llm_result.get("title")
            if isinstance(raw_title, str) and 1 <= len(raw_title.strip()) <= 240:
                title = raw_title.strip()

            raw_storyline = llm_result.get("ai_storyline")
            if isinstance(raw_storyline, str) and raw_storyline.strip():
                storyline = raw_storyline.strip()[:8_000]
                llm_wrote_storyline = True

            raw_steps = llm_result.get("remediation_steps")
            if isinstance(raw_steps, list):
                cleaned_steps = [
                    step.strip()[:500]
                    for step in raw_steps
                    if isinstance(step, str) and step.strip()
                ]
                if cleaned_steps:
                    remediation_steps = cleaned_steps[:10]

    return AnalyzeResponse(
        title=title,
        mitre_tactics=tactics,
        mitre_techniques=techniques,
        ai_storyline=storyline,
        remediation_steps=remediation_steps,
        analysis_source="ai_stage2" if llm_wrote_storyline else "ai_stage2_rag",
    )
