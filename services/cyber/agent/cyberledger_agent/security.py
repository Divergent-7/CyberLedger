"""Strict IP validation and local allowlist enforcement for SOAR mitigation commands."""

from __future__ import annotations

import ipaddress
import logging
from pathlib import Path
from typing import Iterable

logger = logging.getLogger(__name__)

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

PRIVATE_NETWORKS: tuple[IpNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


class TargetIpValidationError(ValueError):
    """Raised when a target IP is syntactically invalid or rejected by safety policy."""


def parse_strict_ip(raw: object) -> IpAddress:
    """Parse a single canonical IPv4/IPv6 address, rejecting CIDRs, ports, or shell characters."""
    if not isinstance(raw, str):
        raise TargetIpValidationError("target_ip must be a string")

    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 45:
        raise TargetIpValidationError("target_ip is empty or exceeds maximum IP length")

    # Reject CIDR notation, whitespace, or control characters explicitly before parsing.
    if "/" in trimmed or any(ch.isspace() for ch in trimmed):
        raise TargetIpValidationError(f"Invalid target_ip '{trimmed}': must be a single IP address")

    try:
        ip_obj = ipaddress.ip_address(trimmed)
    except ValueError as exc:
        raise TargetIpValidationError(f"Invalid IP address '{trimmed}'") from exc

    # Normalize IPv4-mapped IPv6 addresses (::ffff:203.0.113.45 -> 203.0.113.45).
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped

    return ip_obj


def parse_cidr_entry(raw: str) -> IpNetwork:
    """Parse a single IP or CIDR entry into a normalized ip_network."""
    cleaned = raw.split("#", 1)[0].strip()
    if not cleaned:
        raise ValueError("Empty CIDR entry")
    return ipaddress.ip_network(cleaned, strict=False)


class LocalAllowlist:
    """Host-side safety guard that prevents locking out admins, loopback, or protected CIDRs."""

    def __init__(
        self,
        *,
        entries: Iterable[str] = (),
        allowlist_file: Path | None = None,
        host_ip: str | None = None,
        protect_private_ranges: bool = False,
    ) -> None:
        self._static_entries = tuple(entries)
        self._allowlist_file = allowlist_file
        self._protect_private_ranges = protect_private_ranges
        self._host_ip: IpAddress | None = None
        if host_ip:
            try:
                self._host_ip = parse_strict_ip(host_ip)
            except TargetIpValidationError:
                logger.warning("Ignoring invalid host_ip '%s' for local allowlist", host_ip)

    def load_networks(self) -> list[IpNetwork]:
        networks: list[IpNetwork] = []

        if self._host_ip is not None:
            networks.append(ipaddress.ip_network(f"{self._host_ip}/{self._host_ip.max_prefixlen}"))

        for raw in self._static_entries:
            try:
                networks.append(parse_cidr_entry(raw))
            except ValueError:
                logger.warning("Skipping invalid local allowlist CIDR entry: %r", raw)

        if self._allowlist_file and self._allowlist_file.is_file():
            try:
                content = self._allowlist_file.read_text(encoding="utf-8")
            except OSError as exc:
                logger.warning(
                    "Unable to read local allowlist file %s: %s", self._allowlist_file, exc
                )
            else:
                for line_no, raw_line in enumerate(content.splitlines(), start=1):
                    cleaned = raw_line.split("#", 1)[0].strip()
                    if not cleaned:
                        continue
                    try:
                        networks.append(parse_cidr_entry(cleaned))
                    except ValueError:
                        logger.warning(
                            "Skipping invalid CIDR in %s:%d: %r",
                            self._allowlist_file,
                            line_no,
                            cleaned,
                        )

        return networks

    def assert_safe_to_block(self, ip_obj: IpAddress) -> None:
        """Raise TargetIpValidationError if blocking ip_obj violates local safety rules."""
        if ip_obj.is_loopback:
            raise TargetIpValidationError(f"Refusing to block loopback address {ip_obj}")
        if ip_obj.is_unspecified:
            raise TargetIpValidationError(f"Refusing to block unspecified address {ip_obj}")
        if ip_obj.is_multicast:
            raise TargetIpValidationError(f"Refusing to block multicast address {ip_obj}")
        if ip_obj.is_link_local:
            raise TargetIpValidationError(f"Refusing to block link-local address {ip_obj}")
        if self._protect_private_ranges and any(
            ip_obj.version == net.version and ip_obj in net for net in PRIVATE_NETWORKS
        ):
            raise TargetIpValidationError(
                f"Refusing to block private address {ip_obj} (CYBERLEDGER_PROTECT_PRIVATE_RANGES=true)"
            )

        for network in self.load_networks():
            if ip_obj.version == network.version and ip_obj in network:
                raise TargetIpValidationError(
                    f"Target IP {ip_obj} is protected by local host allowlist ({network})"
                )
