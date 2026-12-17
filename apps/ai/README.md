# CyberLedger AI Triage & MITRE ATT&CK Service (`apps/ai`)

Private Python FastAPI microservice called by `@cyberledger/api`'s BullMQ worker (`POST /ai/v1/analyze`) to score rolling attacker IP profiles and synthesize MITRE ATT&CK v15 incident storylines.

## Two-Stage Pipeline

1. **Stage-1 Fast Triage (`ai_stage1`, `<5ms`):**
   - Extracts behavioral features (firewall block velocity, port fan-out, SSH/login brute force, username spraying, HTTP 4xx/5xx bursts, sudo failures, cross-layer kill-chain correlation) and payload exploit signatures (SQLi, RCE, path traversal, XSS, dotfile probing).
   - Scores `risk_score` (`0–100`) and maps matching MITRE ATT&CK tactics/techniques.
   - Scores below `AI_STAGE2_THRESHOLD` (default `75`) return immediately without invoking Stage-2.
2. **Stage-2 MITRE RAG & LLM Synthesis (when `risk_score >= 75`):**
   - Retrieves relevant MITRE ATT&CK v15 techniques and remediation playbooks from `mitre_kb.py`.
   - When `AI_LLM_BASE_URL` and `AI_LLM_API_KEY` are configured (compatible with OpenAI, Neon AI Gateway, or local Ollama), calls `/chat/completions` within a strict `3s` timeout (staying inside the worker's `5s` budget) for enriched storyline synthesis.
   - Cleanly falls back to deterministic MITRE-RAG storyline synthesis if no LLM key is set or if the upstream LLM times out.
   - Reports `analysis_source: "ai_stage2"` only when the LLM wrote the storyline, and `"ai_stage2_rag"` when it fell back to the RAG template. The API persists this as `incidents.analysis_source`.

## Environment Variables

| Variable              | Required    | Default         | Description                                                                      |
| --------------------- | ----------- | --------------- | -------------------------------------------------------------------------------- |
| `AI_INTERNAL_TOKEN`   | Recommended | _(open in dev)_ | Shared Bearer token verified with constant-time comparison                       |
| `AI_STAGE2_THRESHOLD` | No          | `75`            | Minimum risk score to trigger Stage-2 RAG/LLM synthesis                          |
| `AI_LLM_BASE_URL`     | No          | —               | OpenAI-compatible base URL (e.g. Neon AI Gateway or `https://api.openai.com/v1`) |
| `AI_LLM_API_KEY`      | No          | —               | API key for `AI_LLM_BASE_URL`                                                    |
| `AI_LLM_MODEL`        | No          | `gpt-4o-mini`   | Model identifier for Stage-2 synthesis                                           |
| `AI_LLM_TIMEOUT_S`    | No          | `3.0`           | Hard timeout (seconds) for upstream LLM calls                                    |

## Local Run & Tests

```bash
cd apps/ai
uv run --with pytest pytest -v
uv run uvicorn cyberledger_ai.app:app --host 0.0.0.0 --port 8000
```
