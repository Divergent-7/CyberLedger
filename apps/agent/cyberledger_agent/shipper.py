"""Local HTTP relay that wraps Fluent Bit JSON arrays into CyberLedger's /api/v1/ingest envelope."""

from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

import httpx

from .config import AgentConfig

logger = logging.getLogger(__name__)

MAX_EVENTS_PER_BATCH = 500
# Fluent Bit flushes whole chunks (~2 MB+ under a burst); the relay re-chunks them below.
MAX_REQUEST_BYTES = 16 * 1_048_576
SAFE_ENVELOPE_BYTES = 900_000
VALID_LAYERS = frozenset({"firewall", "nginx", "custom_app", "linux_auth"})
# Mirrors MAX_RAW_MESSAGE_LENGTH in apps/api/src/ingest/ingest.schema.ts, which counts
# JS (UTF-16) characters and rejects the whole batch when one field is longer.
MAX_MESSAGE_UTF16_UNITS = 16_384
MESSAGE_FIELDS = ("message", "Message", "log", "msg")
# Pauses between attempts at one envelope. Answering 5xx makes Fluent Bit resend the
# whole chunk, duplicating envelopes already delivered, so a transient failure is
# retried here first.
FORWARD_RETRY_DELAYS_S = (0.5, 2.0)
# The API will never accept this envelope, so asking Fluent Bit to resend it cannot help.
PERMANENT_REJECTIONS = frozenset({400, 413, 422})


def _truncate_utf16(text: str, max_units: int = MAX_MESSAGE_UTF16_UNITS) -> str:
    if len(text) * 2 <= max_units:
        return text
    encoded = text.encode("utf-16-le", "surrogatepass")
    if len(encoded) <= max_units * 2:
        return text
    # A cut inside a surrogate pair leaves half a character; "ignore" drops it.
    return encoded[: max_units * 2].decode("utf-16-le", "ignore")


def normalize_fluent_records(raw_payload: object) -> list[dict[str, Any]]:
    """Extract event objects from either a Fluent Bit JSON array or single JSON object."""
    if isinstance(raw_payload, list):
        records = [item for item in raw_payload if isinstance(item, dict)]
    elif isinstance(raw_payload, dict):
        if isinstance(raw_payload.get("events"), list):
            records = [item for item in raw_payload["events"] if isinstance(item, dict)]
        else:
            records = [raw_payload]
    else:
        return []

    cleaned: list[dict[str, Any]] = []
    for record in records:
        layer = record.get("source_layer")
        if not isinstance(layer, str) or layer not in VALID_LAYERS:
            continue
        for field in MESSAGE_FIELDS:
            value = record.get(field)
            if isinstance(value, str):
                record[field] = _truncate_utf16(value)
        cleaned.append(record)
    return cleaned


def build_ingest_envelopes(
    config: AgentConfig,
    records: list[dict[str, Any]],
    *,
    max_events: int = MAX_EVENTS_PER_BATCH,
    max_bytes: int = SAFE_ENVELOPE_BYTES,
) -> list[bytes]:
    """Chunk records into valid JSON-encoded POST /api/v1/ingest batch envelopes."""
    if not records:
        return []

    base_envelope: dict[str, Any] = {
        "hostname": config.hostname,
        "host_key": config.host_key,
        "agent_version": config.agent_version,
    }
    if config.host_ip:
        base_envelope["host_ip"] = config.host_ip
    if config.os_info:
        base_envelope["os_info"] = config.os_info

    envelopes: list[bytes] = []
    current_chunk: list[dict[str, Any]] = []
    current_size = 256

    for record in records:
        encoded_record = json.dumps(record, separators=(",", ":")).encode("utf-8")
        if current_chunk and (
            len(current_chunk) >= max_events or current_size + len(encoded_record) + 2 > max_bytes
        ):
            payload = {**base_envelope, "events": current_chunk}
            envelopes.append(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            current_chunk = []
            current_size = 256

        current_chunk.append(record)
        current_size += len(encoded_record) + 2

    if current_chunk:
        payload = {**base_envelope, "events": current_chunk}
        envelopes.append(json.dumps(payload, separators=(",", ":")).encode("utf-8"))

    return envelopes


def post_ingest_envelope(
    config: AgentConfig,
    body: bytes,
    *,
    timeout_s: float = 10.0,
    client: httpx.Client | None = None,
) -> int:
    """POST a single JSON envelope to /api/v1/ingest with x-api-key auth."""
    url = f"{config.api_url}/api/v1/ingest"
    headers = {
        "Content-Type": "application/json",
        "x-api-key": config.api_key,
    }
    if client is not None:
        resp = client.post(url, content=body, headers=headers, timeout=timeout_s)
        resp.raise_for_status()
        return int(resp.status_code)

    with httpx.Client(timeout=timeout_s) as ephemeral:
        resp = ephemeral.post(url, content=body, headers=headers)
        resp.raise_for_status()
        return int(resp.status_code)


def _forward_with_retry(
    forwarder: Callable[[AgentConfig, bytes], int], config: AgentConfig, envelope: bytes
) -> None:
    for delay in (*FORWARD_RETRY_DELAYS_S, None):
        try:
            forwarder(config, envelope)
            return
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if delay is None or (status < 500 and status != 429):
                raise
            logger.info("Upstream /api/v1/ingest returned HTTP %s; retrying", status)
        except Exception as exc:
            if delay is None:
                raise
            logger.info("Forwarding to /api/v1/ingest failed (%s); retrying", exc)
        time.sleep(delay)


class FluentBitRelayServer:
    """Loopback-only HTTP server bridging Fluent Bit out_http arrays to /api/v1/ingest."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        forwarder: Callable[[AgentConfig, bytes], int] | None = None,
    ) -> None:
        self.config = config
        self._http_client = httpx.Client(
            timeout=10.0,
            limits=httpx.Limits(max_keepalive_connections=4, max_connections=8),
        )
        self._forwarder: Callable[[AgentConfig, bytes], int] = (
            forwarder
            if forwarder is not None
            else lambda cfg, body: post_ingest_envelope(cfg, body, client=self._http_client)
        )
        self._server = ThreadingHTTPServer(
            (config.fluent_relay_host, config.fluent_relay_port),
            self._build_handler(),
        )
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        config = self.config
        forwarder = self._forwarder

        class RelayHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                if self.path not in ("/ingest", "/"):
                    self.send_error(404, "Not Found")
                    return

                content_length = int(self.headers.get("Content-Length", "0"))
                if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
                    self.send_error(413, "Payload empty or exceeds 16 MiB")
                    return

                raw = self.rfile.read(content_length)
                try:
                    decoded = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self.send_error(400, "Invalid JSON payload")
                    return

                records = normalize_fluent_records(decoded)
                if not records:
                    self.send_response(202)
                    self.end_headers()
                    return

                envelopes = build_ingest_envelopes(config, records)
                try:
                    for envelope in envelopes:
                        try:
                            _forward_with_retry(forwarder, config, envelope)
                        except httpx.HTTPStatusError as exc:
                            if exc.response.status_code not in PERMANENT_REJECTIONS:
                                raise
                            logger.error(
                                "Dropped a batch /api/v1/ingest rejected with HTTP %s: %s",
                                exc.response.status_code,
                                exc.response.text[:300],
                            )
                except httpx.HTTPStatusError as exc:
                    logger.warning(
                        "Upstream /api/v1/ingest returned HTTP %s", exc.response.status_code
                    )
                    self.send_error(502, f"Upstream rejected batch ({exc.response.status_code})")
                    return
                except Exception as exc:
                    logger.warning("Failed forwarding batch to /api/v1/ingest: %s", exc)
                    self.send_error(503, "Upstream ingest unavailable")
                    return

                self.send_response(202)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                logger.debug("fluent-relay: " + format, *args)

        return RelayHandler

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="cyberledger-fluent-relay",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Fluent Bit batch relay listening on http://%s:%d/ingest",
            self.config.fluent_relay_host,
            self.port,
        )

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._http_client.close()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
