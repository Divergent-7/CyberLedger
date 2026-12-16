"""Socket.io /agent client and mitigation ACK handler for CyberLedger SOAR."""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from typing import Any

import socketio

from .config import AgentConfig
from .firewall import FirewallExecutionError, FirewallExecutor, MitigationAction, create_firewall_executor
from .security import LocalAllowlist, TargetIpValidationError, parse_strict_ip

logger = logging.getLogger(__name__)

AGENT_NAMESPACE = "/agent"
MAX_DEDUPE_ENTRIES = 2_048


class MitigationHandler:
    """Validates, authorizes, and executes incoming SOAR mitigation commands."""

    def __init__(
        self,
        *,
        allowlist: LocalAllowlist,
        firewall: FirewallExecutor,
    ) -> None:
        self._allowlist = allowlist
        self._firewall = firewall
        self._lock = threading.Lock()
        self._applied_deliveries: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def handle(self, payload: object) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return {"status": "failed", "error": "Malformed mitigation payload: expected JSON object"}

        action = payload.get("action")
        if action not in ("block", "unblock"):
            return {"status": "failed", "error": f"Unsupported mitigation action: {action!r}"}

        raw_ip = payload.get("target_ip")
        delivery_id = payload.get("delivery_id")
        mitigation_id = payload.get("mitigation_id")

        try:
            ip_obj = parse_strict_ip(raw_ip)
            if action == "block":
                self._allowlist.assert_safe_to_block(ip_obj)
        except TargetIpValidationError as exc:
            logger.warning(
                "Rejected mitigation %s (%s %r): %s",
                mitigation_id,
                action,
                raw_ip,
                exc,
            )
            return {"status": "failed", "error": str(exc)[:1_000]}

        typed_action: MitigationAction = action

        with self._lock:
            if isinstance(delivery_id, str) and delivery_id in self._applied_deliveries:
                logger.info("Returning cached ACK for duplicate delivery_id=%s", delivery_id)
                return self._applied_deliveries[delivery_id]

            try:
                result = self._firewall.apply(typed_action, ip_obj)
            except FirewallExecutionError as exc:
                logger.error(
                    "Firewall execution failed for mitigation %s (%s %s): %s",
                    mitigation_id,
                    typed_action,
                    ip_obj,
                    exc,
                )
                return {"status": "failed", "error": str(exc)[:1_000]}
            except Exception as exc:  # pragma: no cover - defensive guard
                logger.exception("Unexpected error while executing mitigation %s", mitigation_id)
                return {"status": "failed", "error": f"Unexpected agent error: {exc}"[:1_000]}

            logger.info(
                "Applied mitigation %s (delivery=%s): %s %s (%s)",
                mitigation_id,
                delivery_id,
                typed_action,
                ip_obj,
                result.detail,
            )
            ack: dict[str, Any] = {"status": "applied", "error": None}
            if isinstance(delivery_id, str) and delivery_id:
                self._remember_applied(delivery_id, ack)
            return ack

    def _remember_applied(self, delivery_id: str, ack: dict[str, Any]) -> None:
        self._applied_deliveries[delivery_id] = ack
        self._applied_deliveries.move_to_end(delivery_id)
        while len(self._applied_deliveries) > MAX_DEDUPE_ENTRIES:
            self._applied_deliveries.popitem(last=False)


class SoarAgentClient:
    """Persistent outbound-only Socket.io /agent client with heartbeat and graceful shutdown."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        firewall: FirewallExecutor | None = None,
        allowlist: LocalAllowlist | None = None,
    ) -> None:
        self.config = config
        self.allowlist = allowlist or LocalAllowlist(
            entries=config.allowlist_entries,
            allowlist_file=config.allowlist_file,
            host_ip=config.host_ip,
            protect_private_ranges=config.protect_private_ranges,
        )
        self.firewall = firewall or create_firewall_executor(
            config.effective_backend(),
            use_sudo=config.use_sudo,
            timeout_s=config.command_timeout_s,
        )
        self.handler = MitigationHandler(allowlist=self.allowlist, firewall=self.firewall)
        self._stop_event = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None

        self.sio = socketio.Client(
            reconnection=True,
            reconnection_attempts=0,
            reconnection_delay=1,
            reconnection_delay_max=30,
            randomization_factor=0.3,
            logger=False,
            engineio_logger=False,
        )
        self._register_events()

    def _register_events(self) -> None:
        @self.sio.event(namespace=AGENT_NAMESPACE)
        def connect() -> None:
            logger.info(
                "Connected to %s%s as hostname=%s hostKey=%s backend=%s",
                self.config.api_url,
                AGENT_NAMESPACE,
                self.config.hostname,
                self.config.host_key,
                self.config.effective_backend(),
            )

        @self.sio.event(namespace=AGENT_NAMESPACE)
        def connect_error(data: object) -> None:
            logger.warning("Connection to %s%s rejected: %s", self.config.api_url, AGENT_NAMESPACE, data)

        @self.sio.event(namespace=AGENT_NAMESPACE)
        def disconnect() -> None:
            logger.warning("Disconnected from %s%s; awaiting reconnect", self.config.api_url, AGENT_NAMESPACE)

        @self.sio.on("mitigate", namespace=AGENT_NAMESPACE)
        def on_mitigate(payload: object) -> dict[str, Any]:
            return self.handler.handle(payload)

    def start(self) -> None:
        """Connect to the API and start the periodic heartbeat thread."""
        self._stop_event.clear()
        self.sio.connect(
            self.config.api_url,
            namespaces=[AGENT_NAMESPACE],
            auth=self.config.handshake_auth(),
            transports=["websocket", "polling"],
            wait_timeout=10,
        )
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="cyberledger-heartbeat",
            daemon=True,
        )
        self._heartbeat_thread.start()

    def run_forever(self) -> None:
        """Connect and block until stop() is called."""
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=1.0)
        finally:
            self.stop()

    def stop(self) -> None:
        """Gracefully stop heartbeats and close the Socket.io connection."""
        self._stop_event.set()
        if self.sio.connected:
            try:
                self.sio.disconnect()
            except Exception:
                logger.debug("Ignoring error during Socket.io disconnect", exc_info=True)
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=2.0)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.wait(timeout=self.config.heartbeat_interval_s):
            if not self.sio.connected:
                continue
            try:
                ack = self.sio.call("heartbeat", namespace=AGENT_NAMESPACE, timeout=5)
                logger.debug("Heartbeat ACK: %s", ack)
            except Exception as exc:
                logger.warning("Heartbeat failed: %s", exc)
