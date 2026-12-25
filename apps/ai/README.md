# CyberLedger AI Triage & MITRE ATT&CK Service (`apps/ai`)

Private Python FastAPI microservice called by `@cyberledger/api`'s BullMQ worker (`POST /ai/v1/analyze`) to explain what the detection rules found and map it to MITRE ATT&CK v15.

**This service does not score.** The rules live only in TypeScript (`apps/api/src/correlation/fallback-scorer.ts`). The API sends their result as `rules` (`risk_score`, `severity`, `title`, `signals`, `findings`, `mitre_techniques`), and a request without it gets a `422`. The response holds text only, so the risk score is the same when this service is down.

## Two-Stage Pipeline

1. **Stage-1 summary (`ai_stage1`):**
   - Looks up the MITRE ATT&CK techniques and remediation steps for the rules' signals and writes a one-sentence summary.
   - Scores below `AI_STAGE2_THRESHOLD` (default `75`) return here without invoking Stage-2.
2. **Stage-2 MITRE RAG & LLM Synthesis (when `rules.risk_score >= 75`):**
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

## Anomaly model files

`model/` holds the anomaly model in the format agreed in #50: `model.joblib`, `features.json` (the 13 input names, in order) and `metadata.json`. The current files are a **dummy** trained on made-up rows (`"dummy": true`), so loading and scoring can be built (#53) before the lab recording exists. Retrain it with:

```bash
uv run --no-project --with scikit-learn==1.9.1 --with numpy==2.4.6 python apps/ai/model/train_dummy.py
```

Nothing in the service loads these files yet. The real model replaces all three with no code changes.
