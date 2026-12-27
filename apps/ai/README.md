# CyberLedger AI Triage & MITRE ATT&CK Service (`apps/ai`)

Private Python FastAPI microservice called by `@cyberledger/api`'s BullMQ worker (`POST /ai/v1/analyze`) to explain what the detection rules found and map it to MITRE ATT&CK v15.

**The rules are not here.** They live only in TypeScript (`apps/api/src/correlation/fallback-scorer.ts`). The API sends their result as `rules` (`risk_score`, `severity`, `title`, `signals`, `findings`, `mitre_techniques`), and a request without it gets a `422`. This service returns the explanation and, when it has a model, the anomaly model's score. The rule score is the same when it is down.

## Two-Stage Pipeline

1. **Stage-1 summary (`ai_stage1`):**
   - Looks up the MITRE ATT&CK techniques and remediation steps for the rules' signals and writes a one-sentence summary.
   - Scores below `AI_STAGE2_THRESHOLD` (default `75`) return here without invoking Stage-2.
2. **Stage-2 MITRE RAG & LLM Synthesis (when `rules.risk_score >= 75`):**
   - Retrieves relevant MITRE ATT&CK v15 techniques and remediation playbooks from `mitre_kb.py`.
   - When `AI_LLM_BASE_URL` and `AI_LLM_API_KEY` are configured (compatible with OpenAI, Neon AI Gateway, or local Ollama), calls `/chat/completions` within a strict `3s` timeout (staying inside the worker's `5s` budget) for enriched storyline synthesis.
   - Skips the LLM when the request has `write_narrative: false`. The API sends that while the incident's LLM storyline is still up to date, because LLM calls are limited per day.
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

Two more settings control the anomaly model:

- `AI_ANOMALY_MODEL_DIR`: the folder with the model files (default: `model/`).
- `AI_ALLOW_DUMMY_MODEL`: `true` loads a model marked `"dummy": true`. For local work only (default: `false`).

## Local Run & Tests

```bash
cd apps/ai
uv run --with pytest pytest -v
uv run uvicorn cyberledger_ai.app:app --host 0.0.0.0 --port 8000
```

## Anomaly model files

`model/` holds the anomaly model in the format agreed in #50: `model.joblib`, `features.json` (the 10 input names, in order) and `metadata.json`. It is a one-class SVM that learned only what normal traffic looks like, from both labs' train blocks (#49), so it also notices attack types nobody recorded. Train it on `lab export` tables with:

```bash
uv --directory apps/ai run python -m model.train --train lab1=/data/lab1-train.csv --train lab2=/data/lab2-train.csv --out /data/model
```

It believes every `normal` row, so **train it on lab recordings only, never on a live server's traffic**. `--check lab1=/data/other.csv` reports on another table and changes nothing.

`model.compare_classifiers` trains gradient boosting, logistic regression and an Isolation Forest for comparison. The app does not use them: the first two miss attack types they were not trained on, and the last misses most attacks.

- **Request:** the API sends `features`, the row from `buildFeatureRow` that `lab export` also trains on. Inputs are matched by name.
- **Response:** `model` is `{score, threshold_low, threshold, threshold_high}`, or `null` when there is no score. The API uses it to raise or lower the rule score (`combineScores` in `apps/api/src/correlation/model-score.ts`).
- **No usable model:** a missing or broken file, a dummy, or another scikit-learn version than the installed one. The service logs why and keeps explaining. `/health` shows `anomaly_model_loaded`.
- **A new model** replaces all three files with no code changes. If it was trained with another scikit-learn version, change the pin in `pyproject.toml` too.
