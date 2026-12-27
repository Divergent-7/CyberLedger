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

These settings control the models:

- `AI_ANOMALY_MODEL_DIR`: the folder with the model files (default: `model/`).
- `AI_OUTLIER_MODEL_DIR`: the folder with the outlier model files (default: `model/outlier/`).
- `AI_ALLOW_DUMMY_MODEL`: `true` loads a model marked `"dummy": true`. For local work only (default: `false`).

## Local Run & Tests

```bash
cd apps/ai
uv run --with pytest pytest -v
uv run uvicorn cyberledger_ai.app:app --host 0.0.0.0 --port 8000
```

## Anomaly model files

`model/` holds the anomaly model in the format agreed in #50: `model.joblib`, `features.json` (the 14 input names, in order) and `metadata.json`. It is a gradient boosting model trained on both labs' train blocks (#49).

Train real models on `lab export` tables (#51) with the command below. It writes one folder per model type and `results.json`, and compares each model with the rules per session. It never touches `model/`:

```bash
uv --directory apps/ai run python -m model.train --train lab1=/data/lab1-train.csv --out /data/models
```

Add `--test lab1=/data/lab1-test.csv` only once, at the end: nothing may be tuned on the test block.

`model/outlier/` holds a second model in the same format: a one-class SVM that learned only normal traffic. It can raise a score but never lower one, and it catches attack types that nobody recorded. The attack model misses those, and without this second model it could even cancel a correct alert for one. Train it with:

```bash
uv --directory apps/ai run python -m model.train_outlier --train lab1=/data/lab1-train.csv --out /data/outlier
```

It believes every `normal` row, so **train it on lab recordings only, never on a live server's traffic**.

- **Request:** the API sends `features`, the row from `buildFeatureRow` that `lab export` also trains on. Inputs are matched by name.
- **Response:** `model` is `{score, threshold_low, threshold, threshold_high}`, or `null` when there is no score. `outlier` is the same for the second model. The API uses them to raise or lower the rule score (`combineScores` in `apps/api/src/correlation/model-score.ts`).
- **No usable model:** a missing or broken file, a dummy, or another scikit-learn version than the installed one. The service logs why and keeps explaining. `/health` shows `anomaly_model_loaded` and `outlier_model_loaded`.
- **A new model** replaces all three files with no code changes. If it was trained with another scikit-learn version, change the pin in `pyproject.toml` too.
