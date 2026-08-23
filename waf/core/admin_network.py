"""Network admission policy for the administrative surface."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable


def parse_networks(value: str | Iterable[str] | None) -> tuple[ipaddress._BaseNetwork, ...]:
    if isinstance(value, str):
        values = value.split(",")
    else:
        values = value or ()
    networks: list[ipaddress._BaseNetwork] = []
    for raw in values:
        item = str(raw).strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid IP network: {item!r}") from exc
    return tuple(networks)


def _parse_ip(value: str | None) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None


def _in_networks(address: ipaddress._BaseAddress | None, networks: tuple[ipaddress._BaseNetwork, ...]) -> bool:
    return address is not None and any(address in network for network in networks)


def resolve_client_ip(
    direct_ip: str | None,
    forwarded_for: str | None = None,
    trusted_proxy_networks: tuple[ipaddress._BaseNetwork, ...] = (),
) -> str:
    """Resolve forwarded client IP only when the direct peer is trusted."""
    direct = _parse_ip(direct_ip)
    if direct is None:
        return "unknown"
    if not _in_networks(direct, trusted_proxy_networks):
        return str(direct)

    candidates = [part.strip() for part in (forwarded_for or "").split(",")]
    for candidate in candidates:
        parsed = _parse_ip(candidate)
        if parsed is not None:
            return str(parsed)
    return str(direct)


def is_admin_client_allowed(
    direct_ip: str | None,
    allowed_networks: tuple[ipaddress._BaseNetwork, ...],
    forwarded_for: str | None = None,
    trusted_proxy_networks: tuple[ipaddress._BaseNetwork, ...] = (),
) -> bool:
    client_ip = _parse_ip(resolve_client_ip(direct_ip, forwarded_for, trusted_proxy_networks))
    return _in_networks(client_ip, allowed_networks)
