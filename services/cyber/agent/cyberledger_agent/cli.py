"""CLI entrypoint for the CyberLedger SOAR responder agent."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from typing import Sequence

from . import __version__
from .client import SoarAgentClient
from .config import AgentConfig
from .shipper import FluentBitRelayServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberledger-agent",
        description="Zero-inbound CyberLedger SOAR firewall responder agent",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--api-url", help="CyberLedger API base URL (env: CYBERLEDGER_API_URL)")
    parser.add_argument("--api-key", help="Organization API key (env: CYBERLEDGER_API_KEY)")
    parser.add_argument("--hostname", help="Host display name (env: CYBERLEDGER_HOSTNAME)")
    parser.add_argument("--host-key", help="Stable host identifier (env: CYBERLEDGER_HOST_KEY)")
    parser.add_argument("--host-ip", help="Host IP address (env: CYBERLEDGER_HOST_IP)")
    parser.add_argument(
        "--firewall-backend",
        choices=("ufw", "iptables", "dry_run"),
        help="Firewall backend (env: CYBERLEDGER_FIREWALL_BACKEND, default: ufw)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=None,
        help="Validate and simulate firewall changes without invoking ufw/iptables",
    )
    parser.add_argument(
        "--no-sudo",
        action="store_true",
        default=False,
        help="Invoke firewall binary directly without sudo -n (for root containers)",
    )
    parser.add_argument(
        "--allowlist-file",
        help="Path to newline-separated local CIDR allowlist (default: /etc/cyberledger/allowlist.txt)",
    )
    parser.add_argument(
        "--protect-private-ranges",
        action="store_true",
        default=None,
        help="Refuse to block RFC1918/ULA private IP addresses",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        help="Seconds between Socket.io heartbeats (default: 30)",
    )
    parser.add_argument(
        "--enable-fluent-relay",
        action="store_true",
        default=None,
        help="Run loopback HTTP relay (127.0.0.1:24224/ingest) for Fluent Bit batches",
    )
    parser.add_argument(
        "--fluent-relay-port",
        type=int,
        help="Loopback port for Fluent Bit HTTP relay (default: 24224)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Logging verbosity (default: INFO)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    try:
        config = AgentConfig.from_env(
            api_url=args.api_url,
            api_key=args.api_key,
            hostname=args.hostname,
            host_key=args.host_key,
            host_ip=args.host_ip,
            firewall_backend=args.firewall_backend,
            dry_run=args.dry_run,
            use_sudo=False if args.no_sudo else None,
            allowlist_file=args.allowlist_file,
            protect_private_ranges=args.protect_private_ranges,
            heartbeat_interval_s=args.heartbeat_interval,
            fluent_relay_enabled=args.enable_fluent_relay,
            fluent_relay_port=args.fluent_relay_port,
        )
    except ValueError as exc:
        logging.error("Configuration error: %s", exc)
        return 2

    agent = SoarAgentClient(config)
    relay: FluentBitRelayServer | None = None

    def _handle_signal(signum: int, _frame: object) -> None:
        logging.info("Received signal %d; shutting down cyberledger-agent", signum)
        agent.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    try:
        if config.fluent_relay_enabled:
            relay = FluentBitRelayServer(config)
            relay.start()
        agent.run_forever()
    finally:
        if relay is not None:
            relay.stop()

    return 0


if __name__ == "__main__":
    sys.exit(main())
