from __future__ import annotations

import json
import urllib.error
import urllib.request

import httpx
import pytest

from cyberledger_agent import shipper
from cyberledger_agent.config import AgentConfig
from cyberledger_agent.shipper import (
    FluentBitRelayServer,
    build_ingest_envelopes,
    normalize_fluent_records,
)


def _make_config(port: int = 0) -> AgentConfig:
    return AgentConfig.from_env(
        api_url="https://api.cyberledger.dev",
        api_key="cl_live_shipper_test",
        hostname="prod-edge-01",
        host_key="prod-edge-01",
        host_ip="10.0.1.12",
        dry_run=True,
        fluent_relay_port=port,
    )


def test_normalize_and_chunk_fluent_bit_records_into_ingest_envelopes() -> None:
    config = _make_config()
    records = normalize_fluent_records(
        [
            {"source_layer": "nginx", "service_name": "nginx", "message": "GET / 200"},
            {"source_layer": "unknown_layer", "message": "dropped"},
            {"source_layer": "linux_auth", "service_name": "sshd", "message": "Failed password"},
        ]
    )
    assert len(records) == 2

    envelopes = build_ingest_envelopes(config, records, max_events=1)
    assert len(envelopes) == 2

    first = json.loads(envelopes[0].decode("utf-8"))
    assert first["hostname"] == "prod-edge-01"
    assert first["host_key"] == "prod-edge-01"
    assert first["host_ip"] == "10.0.1.12"
    assert len(first["events"]) == 1
    assert first["events"][0]["source_layer"] == "nginx"


def test_fluent_bit_relay_server_forwards_enveloped_batches() -> None:
    forwarded: list[dict[str, object]] = []

    def fake_forwarder(_cfg: AgentConfig, body: bytes) -> int:
        forwarded.append(json.loads(body.decode("utf-8")))
        return 202

    relay = FluentBitRelayServer(_make_config(port=0), forwarder=fake_forwarder)
    relay.start()
    try:
        payload = json.dumps(
            [
                {
                    "timestamp": "2026-12-03T18:10:00.000Z",
                    "source_layer": "firewall",
                    "service_name": "ufw",
                    "message": "[UFW BLOCK] SRC=203.0.113.45 DST=10.0.1.12 DPT=22",
                }
            ]
        ).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{relay.port}/ingest",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 202

        assert len(forwarded) == 1
        assert forwarded[0]["hostname"] == "prod-edge-01"
        events = forwarded[0]["events"]
        assert isinstance(events, list) and len(events) == 1
    finally:
        relay.stop()


def _utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def test_relay_forwards_a_fluent_bit_chunk_larger_than_one_mib() -> None:
    forwarded: list[dict[str, object]] = []

    def fake_forwarder(_cfg: AgentConfig, body: bytes) -> int:
        forwarded.append(json.loads(body.decode("utf-8")))
        return 202

    relay = FluentBitRelayServer(_make_config(port=0), forwarder=fake_forwarder)
    relay.start()
    try:
        # Fluent Bit flushes whole chunks, which reach ~2 MB under a burst.
        records = [
            {"source_layer": "nginx", "message": f"line-{i:05d} " + "x" * 200} for i in range(10_000)
        ]
        payload = json.dumps(records).encode("utf-8")
        assert len(payload) > 2 * 1_048_576
        req = urllib.request.Request(
            f"http://127.0.0.1:{relay.port}/ingest",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 202
    finally:
        relay.stop()

    delivered = [event["message"] for envelope in forwarded for event in envelope["events"]]  # type: ignore[union-attr]
    assert len(delivered) == 10_000


def test_long_message_fields_are_truncated_to_the_api_limit_in_utf16_units() -> None:
    # The API rejects the whole batch if any message-like field exceeds 16,384 JS
    # (UTF-16) characters, so one long attacker-controlled line would blind the batch.
    long_ascii = "A" * 24_000
    long_astral = "\U0001f600" * 9_000  # 9,000 code points, 18,000 UTF-16 units
    records = normalize_fluent_records(
        [
            {"source_layer": "nginx", "message": long_ascii},
            {"source_layer": "nginx", "log": long_astral},
            {"source_layer": "custom_app", "msg": long_ascii, "Message": long_ascii},
            {"source_layer": "nginx", "message": "GET / 200"},
        ]
    )
    envelopes = build_ingest_envelopes(_make_config(), records)
    events = [event for envelope in envelopes for event in json.loads(envelope)["events"]]
    assert len(events) == 4
    for event in events:
        for key in ("message", "Message", "log", "msg"):
            if key in event:
                assert _utf16_units(event[key]) <= 16_384
                assert event[key].encode("utf-8").decode("utf-8") == event[key]
    assert events[0]["message"] == "A" * 16_384
    assert events[1]["log"] == "\U0001f600" * 8_192
    assert events[3]["message"] == "GET / 200"


def _post_records(relay: FluentBitRelayServer, count: int) -> int:
    body = json.dumps(
        [{"source_layer": "nginx", "message": f"line {i}"} for i in range(count)]
    ).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{relay.port}/ingest",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def test_relay_retries_a_failed_envelope_instead_of_resending_delivered_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shipper, "FORWARD_RETRY_DELAYS_S", (0.0, 0.0), raising=False)
    delivered: list[str] = []
    calls = {"n": 0}

    def flaky_forwarder(_cfg: AgentConfig, body: bytes) -> int:
        calls["n"] += 1
        if calls["n"] == 2:
            raise httpx.ReadTimeout("timeout")
        delivered.extend(event["message"] for event in json.loads(body)["events"])
        return 202

    relay = FluentBitRelayServer(_make_config(port=0), forwarder=flaky_forwarder)
    relay.start()
    try:
        # 1,200 records -> 3 envelopes; the second times out once. Answering 5xx here
        # makes Fluent Bit resend the whole chunk, duplicating the first envelope.
        status = _post_records(relay, 1200)
        if status != 202:
            status = _post_records(relay, 1200)  # what Fluent Bit does on 5xx
    finally:
        relay.stop()

    assert status == 202
    assert len(delivered) == 1200
    assert len(set(delivered)) == 1200


def _forwarder_answering(statuses: list[int], calls: list[int]):
    def forwarder(_cfg: AgentConfig, _body: bytes) -> int:
        status = statuses[min(len(calls), len(statuses) - 1)]
        calls.append(status)
        if status >= 400:
            request = httpx.Request("POST", "https://api.cyberledger.dev/api/v1/ingest")
            response = httpx.Response(status, request=request)
            raise httpx.HTTPStatusError(str(status), request=request, response=response)
        return status

    return forwarder


def test_relay_drops_only_the_envelope_the_api_can_never_accept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shipper, "FORWARD_RETRY_DELAYS_S", (0.0, 0.0), raising=False)
    calls: list[int] = []
    relay = FluentBitRelayServer(
        _make_config(port=0), forwarder=_forwarder_answering([202, 400, 202], calls)
    )
    relay.start()
    try:
        # Fluent Bit resends a chunk until it gets 2xx, so a 502 here would resend it forever.
        assert _post_records(relay, 1200) == 202
    finally:
        relay.stop()
    assert calls == [202, 400, 202]


def test_relay_asks_for_a_resend_while_the_api_key_is_rejected() -> None:
    # The operator can fix the key with `cyberledger auth`, so these logs must be kept.
    calls: list[int] = []
    relay = FluentBitRelayServer(
        _make_config(port=0), forwarder=_forwarder_answering([401], calls)
    )
    relay.start()
    try:
        assert _post_records(relay, 3) == 502
    finally:
        relay.stop()
    assert calls == [401]
