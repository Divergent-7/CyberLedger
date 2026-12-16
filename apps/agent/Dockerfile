FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml ./
COPY cyberledger_agent ./cyberledger_agent

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

RUN useradd --system --no-create-home --shell /usr/sbin/nologin cyberledger
USER cyberledger

ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["cyberledger-agent"]
