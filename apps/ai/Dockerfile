FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml ./
COPY cyberledger_ai ./cyberledger_ai
COPY model ./model

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

RUN useradd --system --no-create-home --shell /usr/sbin/nologin cyberledger
USER cyberledger

ENV PYTHONUNBUFFERED=1
ENV PORT=8000
ENV AI_ANOMALY_MODEL_DIR=/app/model
EXPOSE 8000

CMD ["sh", "-c", "uvicorn cyberledger_ai.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
